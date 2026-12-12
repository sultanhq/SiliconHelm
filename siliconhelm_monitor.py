# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux monitoring. Missing counters remain unavailable."""
from collections import deque
import re
import time
import siliconhelm


def counters():
    result={}
    for line in (siliconhelm.read(siliconhelm.PROC/'stat') or '').splitlines():
        parts=line.split()
        if not parts or not re.fullmatch(r'cpu\d*',parts[0]): continue
        try: v=list(map(int,parts[1:9]))
        except ValueError: continue
        if len(v)==8: result[parts[0]]=(sum(v),v[3]+v[4],v[4])
    return result


def integer(path):
    try: return int(siliconhelm.read(path) or '')
    except ValueError: return None


def rapl():
    result={}
    for p in sorted((siliconhelm.SYS/'class/powercap').glob('intel-rapl:*')):
        name=siliconhelm.read(p/'name') or ''
        if not name.startswith('package-'): continue
        limits={}
        for f in sorted(p.glob('constraint_*_name')):
            prefix=f.name.removesuffix('_name')
            power=integer(p/(prefix+'_power_limit_uw'))
            window=integer(p/(prefix+'_time_window_us'))
            limits[siliconhelm.read(f) or prefix]={'watts':None if power is None else power/1e6,'seconds':None if window is None else window/1e6}
        result[name]={'energy':integer(p/'energy_uj'),'range':integer(p/'max_energy_range_uj'),'limits':limits}
    return result


def energy_rate(old,new,elapsed):
    if elapsed<=0 or old['energy'] is None or new['energy'] is None: return None
    delta=new['energy']-old['energy']
    if delta<0:
        if not new['range'] or new['range']!=old['range']: return None
        delta+=new['range']
    if delta<0: return None
    return delta/1e6/elapsed


def spark(values,width=35):
    # ASCII safe even over a non-UTF8 SSH terminal. One column per sample.
    chars='._-~=+*#%@'
    return ''.join(' ' if x is None else chars[min(9,max(0,int(x*9/100)))] for x in list(values)[-width:])


def unicode_spark(values,width=60):
    chars='▁▂▃▄▅▆▇█'
    return ''.join(' ' if x is None else chars[min(7,max(0,int(x*7/100)))] for x in list(values)[-width:])

def frequency(khz):
    try: return f'{int(khz)/1000000:.2f} GHz'
    except (TypeError,ValueError):return 'Unavailable'

def cpu_frequency(policies,cpu):
    # Ambiguous or missing membership is unavailable, never inferred from
    # the policy directory number.
    matches=[p for p in policies if cpu in p.get('cpus',[])]
    return frequency(matches[0].get('scaling_cur_freq')) if len(matches)==1 else 'Unavailable'


def pressure(kind):
    raw=siliconhelm.read(siliconhelm.PROC/'pressure'/kind) or ''
    m=re.search(r'^some avg10=([\d.]+) avg60=([\d.]+) avg300=([\d.]+)',raw,re.M)
    return tuple(map(float,m.groups())) if m else None


class Monitor:
    def __init__(self):
        self.prev={}; self.previous_power={}; self.timestamp=None; self.cpu={}; self.power={}; self.packages={}
        self.history={k:deque(maxlen=60) for k in ('cpu','ram')}; self.temps={}; self.temp_stats={}; self.mem={}; self.policies=[]; self.psi={}; self.io=None; self.sensor_rows=[]
    def sample(self,now=None):
        now=time.monotonic() if now is None else now
        if self.timestamp is not None and now-self.timestamp<1: return
        ticks=counters(); power=rapl(); elapsed=now-self.timestamp if self.timestamp is not None else 0
        self.cpu={k:siliconhelm.cpu_usage(self.prev[k],v) for k,v in ticks.items() if k in self.prev}
        self.power={k:energy_rate(self.previous_power[k],v,elapsed) for k,v in power.items() if k in self.previous_power and 0<elapsed<=10}
        self.packages=power; self.prev=ticks; self.previous_power=power; self.timestamp=now
        self.mem=siliconhelm.meminfo(); total=self.mem['MemTotal']; available=self.mem['MemAvailable']
        self.ram_percent=100*(total-available)/total if total and available is not None and 0<=available<=total else None
        self.history['cpu'].append((self.cpu.get('cpu') or {}).get('busy_percent')); self.history['ram'].append(self.ram_percent)
        self.policies=siliconhelm.policies(); self.psi={k:pressure(k) for k in ('cpu','memory','io')}
        self.temps={}
        self.sensor_rows=siliconhelm.sensors()
        for s in self.sensor_rows:
            if s['unit']!='C': continue
            key=s['sensor_id']; val=s['value']; self.temps[key]=val
            low,high,mean,n=self.temp_stats.get(key,(val,val,0,0))
            self.temp_stats[key]=(min(low,val),max(high,val),(mean*n+val)/(n+1),n+1)
    def reset(self): self.temp_stats={}; [q.clear() for q in self.history.values()]
