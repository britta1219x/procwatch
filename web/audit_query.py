"""只读审计检索：参数化过滤、固定写入水位分页、有限 CSV 导出。"""
import csv
import io
import re
import sqlite3
import process_evidence
from datetime import datetime

EXPORT_LIMIT = 10000
COLUMNS = ('id','happened_at','host_id','source','event_type','pid','ppid','uid',
           'username','process_name','command_path','target','risk_level')


class QueryError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def parse(query):
    allowed = {'type','risk','q','host_id','source','pid','uid','start','end','page','page_size','snapshot_id'}
    if set(query) - allowed or any(len(v) != 1 for v in query.values()):
        raise QueryError('查询参数未知或重复。')
    values = {k: v[0].strip() for k,v in query.items()}
    for key, maximum in [('q',200),('host_id',200),('source',100)]:
        if len(values.get(key,'')) > maximum or any(ord(c)<32 for c in values.get(key,'')):
            raise QueryError(f'{key} 参数过长或含控制字符。')
    if values.get('type','') not in ('','execve','openat','connect'):
        raise QueryError('事件类型无效。')
    if values.get('risk','') not in ('','high','medium','low'):
        raise QueryError('风险等级无效。')
    for key,default,minimum,maximum in [('page',1,1,1000000),('page_size',50,1,200),
                                       ('snapshot_id',None,0,9223372036854775807),
                                       ('pid',None,0,4294967295),('uid',None,0,4294967295)]:
        raw=values.get(key,'')
        if not raw:
            values[key]=default
        elif not re.fullmatch(r'[0-9]{1,19}',raw) or not minimum <= int(raw) <= maximum:
            raise QueryError(f'{key} 参数无效。')
        else:
            values[key]=int(raw)
    times={}
    for key in ('start','end'):
        raw=values.get(key,'')
        if not raw:
            continue
        try:
            stamp=datetime.fromisoformat(raw.replace('Z','+00:00'))
            if stamp.utcoffset() is None or not 1 <= stamp.year <= 9999:
                raise ValueError()
        except (ValueError,OverflowError):
            raise QueryError('时间须为带时区的 ISO 时间。')
        times[key]=stamp
        values[key]=stamp.isoformat()
    if len(times)==2 and times['start'] > times['end']:
        raise QueryError('开始时间不能晚于结束时间。')
    return values


def where(params, snapshot):
    conditions=['id <= ?']; values=[snapshot]
    for key,column in [('type','event_type'),('risk','risk_level'),('host_id','host_id'),
                       ('source','source'),('pid','pid'),('uid','uid')]:
        value=params.get(key)
        if value is not None and value != '':
            conditions.append(f'{column} = ?'); values.append(value)
    for key,operator in [('start','>='),('end','<=')]:
        if params.get(key):
            conditions.append(f'julianday(happened_at) {operator} julianday(?)')
            values.append(params[key])
    if params.get('q'):
        # 按字面子串查找；% 和 _ 不充当通配符。
        keyword=params['q'].replace('\\','\\\\').replace('%','\\%').replace('_','\\_')
        conditions.append("(process_name LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR command_path LIKE ? ESCAPE '\\')")
        values.extend(['%'+keyword+'%']*4)
    return ' AND '.join(conditions),values


def read(conn, params, export=False):
    conn.row_factory=sqlite3.Row
    # 整次读取使用 SQLite 读事务，水位、总数和页内容来自同一个数据库视图。
    conn.execute('BEGIN')
    try:
        maximum=conn.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
        snapshot=params['snapshot_id']
        if snapshot is None:
            snapshot=maximum
        if snapshot > maximum:
            raise QueryError('查询水位已失效，请重新查询。',409)
        condition,values=where(params,snapshot)
        total=conn.execute('SELECT COUNT(*) FROM events WHERE '+condition,values).fetchone()[0]
        if export and total > EXPORT_LIMIT:
            raise QueryError(f'匹配 {total} 条，超过单次导出上限 {EXPORT_LIMIT} 条，请缩小时间或筛选范围。',413)
        limit=EXPORT_LIMIT if export else params['page_size']
        offset=0 if export else (params['page']-1)*limit
        rows=conn.execute('SELECT '+','.join(COLUMNS)+',process_snapshot_json FROM events WHERE '+condition+
                          ' ORDER BY julianday(happened_at) DESC,id DESC LIMIT ? OFFSET ?',values+[limit,offset]).fetchall()
        items=[]
        for record in rows:
            item=dict(record)
            item['process_snapshot']=process_evidence.decode(item.pop('process_snapshot_json'))
            item['path_evidence']=process_evidence.describe(item['command_path'] or '',item['process_snapshot'])
            items.append(item)
        return {'items':items,'total':total,'page':params['page'],
                'page_size':params['page_size'],'snapshot_id':snapshot,
                'pages':max(1,(total+params['page_size']-1)//params['page_size']),
                'export_limit':EXPORT_LIMIT}
    finally:
        conn.rollback()  # 本模块只读，不提交写入。


def csv_bytes(items):
    output=io.StringIO(newline='')
    writer=csv.writer(output)
    writer.writerow(['事件编号','事件时间','主机ID','来源','类型','PID','PPID','UID','用户','程序','程序路径','目标','风险'])
    for item in items:
        row=[]
        for key in COLUMNS:
            value=item.get(key)
            text='' if value is None else str(value)
            # 公式注入防护：只改变导出副本，数据库原始证据不改动。
            if isinstance(value,str) and (text.lstrip().startswith(('=','+','-','@')) or text.startswith(('\t','\r','\n'))):
                text="'"+text
            row.append(text)
        writer.writerow(row)
    return ('\ufeff'+output.getvalue()).encode('utf-8')
