"""只读 /proc 事后快照。未绑定内核事件的进程启动身份，不是白名单依据。"""
from datetime import datetime
import errno
import os
from pathlib import Path
import platform


def _stat(directory, pid):
    fd = os.open('stat', os.O_RDONLY | getattr(os,'O_CLOEXEC',0), dir_fd=directory)
    try:
        raw = os.read(fd,4097).decode('utf-8')
    finally:
        os.close(fd)
    start,end = raw.find('('),raw.rfind(')')
    fields = raw[end+1:].split()
    if len(raw)>4096 or start<1 or end<=start or len(fields)<20 or int(raw[:start].strip())!=pid:
        raise ValueError('stat 格式无效')
    ppid,ticks=int(fields[1]),int(fields[19])
    if not 0<=ppid<=4294967295 or not 0<=ticks<=9223372036854775807:
        raise ValueError('stat 编号无效')
    return raw[start+1:end],ppid,ticks


def snapshot(pid,proc_root=Path('/proc')):
    value={'source':'procfs_after_event','status':'unavailable','executable':None,'ppid':None,
           'start_ticks':None,'checked_at':datetime.now().astimezone().isoformat(timespec='microseconds')}
    if type(pid) is not int or pid<=0:
        value['status']='not_attempted';return value
    if Path(proc_root)==Path('/proc') and platform.system()!='Linux':
        value['status']='unsupported_platform';return value
    directory=None
    try:
        # 固定目录 FD，已打开的旧进程目录不会因 PID 重用指向新进程。
        directory=os.open(Path(proc_root)/str(pid),os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|getattr(os,'O_CLOEXEC',0))
        before=_stat(directory,pid)
        executable=os.readlink('exe',dir_fd=directory)
        after=_stat(directory,pid)
        second=os.readlink('exe',dir_fd=directory)
        if before!=after or executable!=second:
            value['status']='changed_during_read';return value
        if not executable.startswith('/') or len(executable)>4096 or any(ord(c)<32 for c in executable):
            raise ValueError('exe 路径格式无效')
        value.update(status='observed_unbound',executable=executable,ppid=after[1],start_ticks=after[2])
    except PermissionError:
        value['status']='permission_denied'
    except OSError as exc:
        value['status']='unavailable' if exc.errno in (errno.ENOENT,errno.ESRCH) else 'read_error'
    except (ValueError,UnicodeError,IndexError):
        value['status']='invalid_proc_data'
    finally:
        if directory is not None:os.close(directory)
    return value
