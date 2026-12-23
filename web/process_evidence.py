"""采集端声明的事后进程快照校验与证据说明；不改变规则匹配或原始路径。"""
from datetime import datetime
import json

STATUSES={'observed_unbound':'事后快照，未绑定内核事件身份','changed_during_read':'读取期间进程信息变化，快照已丢弃',
          'unavailable':'进程已退出或 /proc 信息不可用','permission_denied':'无权限读取',
          'read_error':'读取失败','invalid_proc_data':'进程信息格式无效',
          'unsupported_platform':'平台不支持 /proc 采样','not_attempted':'没有有效 PID，未采样'}


def validate(value):
    if value is None:return None
    if not isinstance(value,dict) or set(value)!={'source','status','executable','ppid','start_ticks','checked_at'}:
        raise ValueError('process_snapshot 字段无效')
    if value['source']!='procfs_after_event' or value['status'] not in STATUSES:
        raise ValueError('进程快照来源/状态无效')
    stamp=value['checked_at']
    if not isinstance(stamp,str) or len(stamp)>50:
        raise ValueError('进程快照时间无效')
    try:
        if datetime.fromisoformat(stamp.replace('Z','+00:00')).utcoffset() is None:raise ValueError()
    except ValueError:
        raise ValueError('进程快照时间须带时区')
    if value['status']=='observed_unbound':
        path=value['executable']
        if not isinstance(path,str) or not path.startswith('/') or len(path)>4096 or any(ord(c)<32 for c in path):
            raise ValueError('快照路径无效')
        for field,maximum in [('ppid',4294967295),('start_ticks',9223372036854775807)]:
            number=value[field]
            if type(number) is not int or not 0<=number<=maximum:raise ValueError('快照编号无效')
    elif any(value[field] is not None for field in ('executable','ppid','start_ticks')):
        raise ValueError('失败快照不能携带未核验的身份字段')
    return dict(value)


def decode(raw):
    if not raw:return None
    try:return validate(json.loads(raw))
    except (ValueError,TypeError):return None


def describe(command_path,snapshot):
    text=('事件自带路径：'+command_path+'。') if command_path else '事件未提供程序完整路径。'
    if snapshot is None:return text+' 未采集事后快照。'
    text+=' '+STATUSES[snapshot['status']]+'。'
    if snapshot['status']=='observed_unbound':
        text+=f" 读取到 {snapshot['executable']}；事后 PPID {snapshot['ppid']}，启动 ticks {snapshot['start_ticks']}。"
    return text+' 采样时间 '+snapshot['checked_at']+'；不能据此证明事件当时的程序身份或业务意图。'
