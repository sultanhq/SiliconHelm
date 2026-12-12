# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only sensor capability inventory and fan curve previews."""
import re
from collections import defaultdict
import siliconhelm


def sensor_inventory():
    result=[]
    for hw in sorted((siliconhelm.SYS/'class/hwmon').glob('hwmon*')):
        result.append({'chip':siliconhelm.read(hw/'name') or hw.name,'driver':(hw/'device/driver').resolve().name if (hw/'device/driver').exists() else 'unknown','fans':len(list(hw.glob('fan[0-9]*_input'))),'voltages':len(list(hw.glob('in[0-9]*_input'))),'pwm_controls':len([p for p in hw.glob('pwm*') if re.fullmatch(r'pwm\d+',p.name)])})
    return result


def curves(rows):
    groups=defaultdict(dict)
    for row in rows:
        q=row['question']; m=re.fullmatch(r'((?:CPU|SYS|PUMP) Fan\d+) level ([1-4]) (Temperature|Fan Speed)',q['name'].strip(),re.I)
        if m:
            fan,level,kind=m.groups(); groups[fan][(int(level),kind.casefold())]=groups[fan].get((int(level),kind.casefold()),[])+[row]
    result={}
    for fan,fields in groups.items():
        pts=[]
        for i in range(1,5):
            t=fields.get((i,'temperature'),[]); s=fields.get((i,'fan speed'),[])
            if len(t)!=1 or len(s)!=1: break
            try: point=(int(t[0]['question']['answer']),int(s[0]['question']['answer']))
            except (ValueError,TypeError): break
            if not all(0<=v<=100 for v in point): break
            pts.append(point)
        if len(pts)==4: result[fan]=pts
    return result


def valid_curve(points):
    return len(points)==4 and all(0<=t<=100 and 0<=s<=100 for t,s in points) and all(a[0]<b[0] and a[1]<=b[1] for a,b in zip(points,points[1:]))


def curve_preview(fan, original, proposed, digest):
    if not digest or not valid_curve(proposed) or proposed==original: raise siliconhelm.SiliconHelmError('Curve requires ascending temperatures and nondecreasing duty, with a change')
    return {'name':fan+' curve','stored':str(original),'proposed':str(proposed),'snapshot_sha256':digest,'applicability':'unverified; not a live PWM control','write_allowed':False}
