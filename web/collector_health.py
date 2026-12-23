"""采集端心跳校验与展示状态；进程存活不等于 eBPF 挂载或零漏采证明。"""
from datetime import datetime
import re

COUNTERS=('pending','pending_bytes','received_total','acknowledged_total',
          'failed_attempts','dropped_capacity','invalid_lines','max_events','max_bytes')
PROBES=('procwatch_execve','procwatch_openat')


def validate(value):
    if not isinstance(value,dict):
        raise ValueError('collector 必须为对象')
    result={}
    for key in COUNTERS:
        number=value.get(key)
        if type(number) is not int or not 0<=number<=9223372036854775807:
            raise ValueError(key+' 必须为非负整数')
        result[key]=number
    if not result['max_events'] or not result['max_bytes']:
        raise ValueError('队列上限必须大于零')
    for key in ('collected_at','created_at','last_success_at','oldest_pending_at'):
        raw=value.get(key)
        if raw is None and key in ('last_success_at','oldest_pending_at'):
            result[key]=None;continue
        if not isinstance(raw,str) or len(raw)>50:
            raise ValueError(key+' 时间无效')
        try:
            stamp=datetime.fromisoformat(raw.replace('Z','+00:00'))
            if stamp.utcoffset() is None:
                raise ValueError()
        except (ValueError,OverflowError):
            raise ValueError(key+' 必须为带时区 ISO 时间')
        result[key]=stamp.isoformat()
    for key in ('bridge_version','runtime_id'):
        raw=value.get(key)
        if not isinstance(raw,str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}',raw):
            raise ValueError(key+' 格式无效')
        result[key]=raw
    probes=value.get('probes')
    if not isinstance(probes,dict) or set(probes)!=set(PROBES):
        raise ValueError('采集进程状态不完整')
    if any(p not in ('starting','running','exited','stdout_closed') for p in probes.values()):
        raise ValueError('采集进程状态无效')
    result['probes']=probes
    error=value.get('last_error')
    if error is not None and (not isinstance(error,str) or not re.fullmatch(r'auth|transport|invalid_response|http_[0-9]{3}',error)):
        raise ValueError('错误类型无效')
    result['last_error']=error
    # 探针尚未提供 Ring Buffer reserve 失败计数，不接受伪装成 0。
    if value.get('kernel_dropped') is not None:
        raise ValueError('当前版本内核漏采计数必须为未知')
    result['kernel_dropped']=None
    return result


def view(status,received_at,current=None):
    stamp=datetime.fromisoformat(received_at)
    age=max(0,((current or datetime.now().astimezone())-stamp).total_seconds())
    stale=age>45
    state='unknown' if stale else 'degraded' if (
        any(value!='running' for value in status['probes'].values())
        or status['pending']>0 or status['last_error']) else 'reporting'
    return {**status,'received_at':received_at,'age_seconds':round(age,1),
            'stale':stale,'state':state,
            'note':'进程存活不证明探针挂载成功；内核 Ring Buffer 漏采数量未知。累计计数属于当前队列文件，不等于本次启动计数。'}
