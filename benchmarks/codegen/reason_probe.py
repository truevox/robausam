"""Bounded native reasoning-mode code synthesis smoke test."""
import argparse,json,shlex,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parent/'fidelity'))
from vibe_probe import REMOTE
R=REMOTE.replace("'--reasoning-format','deepseek','--reasoning-budget','96'","'--reasoning-format','none'")
old="t=time.monotonic();payload={'model':'vibethinker-eval','temperature':0,'max_tokens':144,'messages':[{'role':'system','content':task['system']},{'role':'user','content':task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}"
new="t=time.monotonic();payload={'model':'vibethinker-eval','temperature':1.0,'top_p':0.95,'top_k':0,'seed':42,'max_tokens':1024,'messages':[{'role':'user','content':task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}"
assert R.count(old)==1;R=R.replace(old,new).replace('timeout=30) as r:out=json.load(r)','timeout=135) as r:out=json.load(r)')
old="row.update(content=m.get('content'),reasoning_chars=len(m.get('reasoning_content') or ''),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))"
new="""import re
   content=m.get('content') or ''; finals=re.findall(r'(?m)^FINAL:\\s*([^\\n]+)\\s*$',content);answer=finals[-1].strip() if finals and c.get('finish_reason')=='stop' else None;row.update(content=answer,raw_chars=len(content),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))"""
assert R.count(old)==1;R=R.replace(old,new)
PROMPT='Solve this mathematical program synthesis problem. Inputs a and b are signed 32-bit integers. The result r must be a signed 64-bit integer satisfying r + a = b for every input pair. Find a single Python arithmetic expression for r in terms of a and b. You may reason before answering. On the last line write FINAL: followed by the expression.'
def main():
 p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();result={'model':'vibe-reasoning','mode':'user-only sampled reasoning smoke test, vendor sampling settings, 1024 token cap','events':[]};a.out.write_text(json.dumps(result,indent=2)+'\n');cmd=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',a.host,'timeout --signal=TERM --kill-after=10 165 python3 -u -c '+shlex.quote(R)]
 with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
  proc.stdin.write(json.dumps({'tasks':[{'id':'reverse_difference','role':'codegen','user':PROMPT}]}));proc.stdin.close()
  for line in proc.stdout:
   e=json.loads(line);result['events'].append(e);a.out.write_text(json.dumps(result,indent=2)+'\n');print(line.rstrip(),flush=True)
  rc=proc.wait();result['exit_code']=rc;a.out.write_text(json.dumps(result,indent=2)+'\n')
  if rc:raise SystemExit(rc)
if __name__=='__main__':main()
