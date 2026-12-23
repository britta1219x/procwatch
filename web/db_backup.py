"""ProcWatch 本地数据库在线备份、校验与隔离恢复演练；没有覆盖线上库的命令。"""
import argparse
from contextlib import closing
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time

ROOT=Path(__file__).resolve().parent
FORMAT='procwatch-db-backup-v1'
REQUIRED={'events':{'id','event_uid','process_snapshot_json'},
          'alerts':{'id','event_id','status','rule_version'},
          'rules':{'id','rule_key','version','config_json'},
          'security_alert_groups':{'id','status','version'},
          'security_alert_members':{'alert_id','group_id'},
          'alert_action_history':{'id','group_id','note','version'},
          'rule_change_history':{'id','rule_id','note','version'},
          'event_rule_evaluations':{'event_id','rule_key','rule_version','decision'}}


class BackupError(Exception):pass


def now():return datetime.now().astimezone().isoformat(timespec='microseconds')


def regular(path,private=False):
    path=Path(path)
    info=path.lstat() # 不接受文件符号链接，缺失时不创建空库。
    if not stat.S_ISREG(info.st_mode):raise BackupError('须为普通文件：'+str(path))
    if private and (info.st_uid!=os.geteuid() or info.st_mode&0o077):
        raise BackupError('备份文件须由当前用户持有，且仅当前用户可读写：'+str(path))
    return path


def private_directory(path,create=False):
    path=Path(path).absolute()
    if create:path.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise BackupError('输出/备份目录须由当前用户持有且权限为 700；不自动修改已有目录：'+str(path))
    return path


def digest(path):
    h=hashlib.sha256();size=0
    with regular(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):
            h.update(block);size+=len(block)
    return {'bytes':size,'sha256':h.hexdigest()}


def readonly(path):
    connection=sqlite3.connect(regular(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=5)
    connection.execute('PRAGMA query_only=ON')
    return connection


def inspect_database(path,timeout=60):
    deadline=time.monotonic()+timeout
    with closing(readonly(path)) as conn:
        conn.set_progress_handler(lambda:int(time.monotonic()>deadline),10000)
        conn.execute('BEGIN')
        if conn.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
            raise BackupError('SQLite 完整性检查失败')
        if conn.execute('PRAGMA foreign_key_check').fetchone() is not None:
            raise BackupError('SQLite 外键检查失败；不自动修复原数据')
        schema=conn.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()
        tables={row[1] for row in schema if row[0]=='table'}
        for name,fields in REQUIRED.items():
            columns={row[1] for row in conn.execute('PRAGMA table_info("'+name+'")')}
            if name not in tables or not fields<=columns:
                raise BackupError('不是当前 ProcWatch 数据库，缺少表/列：'+name)
        counts={name:conn.execute('SELECT COUNT(*) FROM "'+name.replace('"','""')+'"').fetchone()[0] for name in sorted(tables)}
        return {'schema_sha256':hashlib.sha256(json.dumps(schema,ensure_ascii=False,separators=(',',':')).encode()).hexdigest(),
                'tables':counts,'max_event_id':conn.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0],
                'user_version':conn.execute('PRAGMA user_version').fetchone()[0]}


def create_file(path):
    return os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)


def write_json(path,value):
    with os.fdopen(create_file(path),'w',encoding='utf-8') as stream:
        json.dump(value,stream,ensure_ascii=False,indent=2,allow_nan=False)
        stream.write('\n');stream.flush();os.fsync(stream.fileno())


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
    try:os.fsync(fd)
    finally:os.close(fd)


def publish(stage,prefix):
    # 唯一目录发布；中途失败留下 .partial-*，不覆盖旧备份，也不清理用户文件。
    name=prefix+'-'+datetime.now().astimezone().strftime('%Y%m%dT%H%M%S%f')+'-'+stage.name.rsplit('-',1)[-1]
    final=stage.with_name(name)
    if final.exists():raise BackupError('输出目录已存在，停止：'+str(final))
    sync_directory(stage)
    stage.rename(final)
    sync_directory(final.parent)
    return final


def _contents(bundle):
    bundle=private_directory(bundle)
    db=regular(bundle/'procwatch.db',private=True)
    metadata=regular(bundle/'manifest.json',private=True)
    if metadata.stat().st_size>1024*1024:raise BackupError('备份说明文件过大')
    with metadata.open(encoding='utf-8') as stream:manifest=json.load(stream)
    expected={'format','created_at','database_file','database_bytes','database_sha256','snapshot'}
    if not isinstance(manifest,dict) or set(manifest)!=expected or manifest['format']!=FORMAT or manifest['database_file']!='procwatch.db':
        raise BackupError('备份格式不支持；不接受任意文件路径')
    stamp=manifest['created_at']
    if not isinstance(stamp,str) or datetime.fromisoformat(stamp).utcoffset() is None:
        raise BackupError('备份时间无效')
    for suffix in ('-wal','-shm','-journal'):
        sidecar=bundle/('procwatch.db'+suffix)
        if sidecar.exists() or sidecar.is_symlink():raise BackupError('备份不是独立数据库文件')
    with db.open('rb') as stream:header=stream.read(20)
    if header[:16]!=b'SQLite format 3\x00' or header[18:20]!=b'\x01\x01':
        raise BackupError('备份须为已归并的独立 SQLite 数据库，不能依赖 WAL')
    before=digest(db)
    if type(manifest['database_bytes']) is not int or before!={'bytes':manifest['database_bytes'],'sha256':manifest['database_sha256']}:
        raise BackupError('数据库大小或 SHA-256 不匹配')
    snapshot=inspect_database(db)
    if snapshot!=manifest['snapshot']:raise BackupError('数据库结构/记录统计与说明不一致')
    if digest(db)!=before:raise BackupError('校验期间数据库发生变化')
    return manifest


def verify(bundle):
    bundle=Path(bundle)
    if not bundle.name.startswith('backup-'):raise BackupError('只接受已发布 backup-*，不接受 .partial-*')
    return _contents(bundle)


def backup(database,output_dir,timeout=60):
    source=regular(database)
    output=private_directory(output_dir,create=True)
    stage=Path(tempfile.mkdtemp(prefix='.partial-backup-',dir=output))
    db=stage/'procwatch.db'
    os.close(create_file(db))
    try:
        deadline=time.monotonic()+timeout
        def progress(status,remaining,total):
            if time.monotonic()>deadline:raise BackupError('在线复制超时，请稍后重试')
        with closing(readonly(source)) as src,closing(sqlite3.connect(db,timeout=5)) as dst:
            src.backup(dst,pages=256,progress=progress,sleep=.05)
        # 重新打开完成的副本，让 pager 重新识别复制来的 WAL 头再转换模式。
        # 不能沿用复制前的目标连接状态，误判已为 DELETE 而留下共享内存文件。
        with closing(sqlite3.connect(db,timeout=5)) as dst:
            if dst.execute('PRAGMA journal_mode=DELETE').fetchone()[0]!='delete':
                raise BackupError('无法生成独立数据库文件')
        # 部分 SQLite 平台转换后留下无数据的共享内存文件。只移除本次新建
        # staging 内的 shm，且有任何 WAL/journal 时拒绝发布；从不清理线上辅助文件。
        for suffix in ('-wal','-journal'):
            sidecar=stage/('procwatch.db'+suffix)
            if sidecar.exists() or sidecar.is_symlink():raise BackupError('副本仍有日志文件，拒绝发布')
        shared=stage/'procwatch.db-shm'
        if shared.exists() or shared.is_symlink():regular(shared,private=True).unlink()
        with db.open('rb') as stream:os.fsync(stream.fileno())
        info=digest(db)
        manifest={'format':FORMAT,'created_at':now(),'database_file':'procwatch.db',
                  'database_bytes':info['bytes'],'database_sha256':info['sha256'],
                  'snapshot':inspect_database(db,timeout)}
        write_json(stage/'manifest.json',manifest)
        _contents(stage)
        return publish(stage,'backup')
    except Exception as exc:
        raise BackupError('备份未完成；不覆盖线上库。未发布副本保留在 '+str(stage)+'；'+str(exc)) from exc


def latest(output_dir):
    root=private_directory(output_dir)
    candidates=sorted(p for p in root.iterdir() if p.name.startswith('backup-') and p.is_dir() and not p.is_symlink())
    if not candidates:raise BackupError('没有已发布备份，请先运行 backup')
    # 最新备份校验失败时不静默回退到更旧版本。
    return candidates[-1]


def drill(bundle,output_dir):
    bundle=Path(bundle)
    manifest=verify(bundle)
    output=private_directory(output_dir,create=True)
    stage=Path(tempfile.mkdtemp(prefix='.partial-drill-',dir=output))
    db=stage/'procwatch.db'
    try:
        with regular(bundle/'procwatch.db',private=True).open('rb') as src,os.fdopen(create_file(db),'wb') as dst:
            for block in iter(lambda:src.read(1024*1024),b''):dst.write(block)
            dst.flush();os.fsync(dst.fileno())
        info=digest(db)
        if info!={'bytes':manifest['database_bytes'],'sha256':manifest['database_sha256']}:
            raise BackupError('恢复副本与备份不一致，或复制时源发生变化')
        snapshot=inspect_database(db)
        if snapshot!=manifest['snapshot']:raise BackupError('恢复副本结构/统计不一致')
        if digest(db)!=info:raise BackupError('演练校验期间副本发生变化')
        report={'format':'procwatch-db-drill-v1','checked_at':now(),'result':'verified_offline_copy',
                'backup_name':bundle.name,'database_sha256':info['sha256'],'snapshot':snapshot,
                'boundary':'仅验证隔离数据库副本；未替换线上库、未启动服务、不包含代码/密钥/Rocky 队列，不证明整机灾难恢复。'}
        write_json(stage/'report.json',report)
        return publish(stage,'drill'),report
    except Exception as exc:
        raise BackupError('隔离恢复演练失败；线上库未动。未发布副本保留在 '+str(stage)+'；'+str(exc)) from exc


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest='command',required=True)
    create=commands.add_parser('backup',help='在线备份，不停服务')
    create.add_argument('--database',type=Path,default=ROOT/'data/procwatch.db')
    create.add_argument('--output-dir',type=Path,default=ROOT/'backups')
    for name in ('verify','drill'):
        command=commands.add_parser(name,help='只读校验备份' if name=='verify' else '恢复到新隔离目录并核验')
        choose=command.add_mutually_exclusive_group(required=True)
        choose.add_argument('--bundle',type=Path)
        choose.add_argument('--latest',action='store_true')
        command.add_argument('--backup-dir',type=Path,default=ROOT/'backups')
        if name=='drill':command.add_argument('--output-dir',type=Path,default=ROOT/'restore-drills')
    args=parser.parse_args()
    try:
        if args.command=='backup':
            bundle=backup(args.database,args.output_dir)
            value=verify(bundle)
            print('备份及校验通过：'+str(bundle))
        else:
            bundle=args.bundle if args.bundle else latest(args.backup_dir)
            if args.command=='verify':
                value=verify(bundle);print('备份校验通过：'+str(bundle))
            else:
                directory,value=drill(bundle,args.output_dir)
                print('隔离恢复核验通过，线上库未替换：'+str(directory))
        print(json.dumps(value,ensure_ascii=False,indent=2))
        return 0
    except (BackupError,OSError,sqlite3.Error,ValueError,TypeError) as exc:
        print('失败：'+str(exc),file=__import__('sys').stderr)
        return 1


if __name__=='__main__':raise SystemExit(main())
