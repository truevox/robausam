"""Separate constrained answer-format test and bounded reasoning verification."""
import argparse,json,shlex,subprocess
from pathlib import Path
from short_probe import OPTIONS,PROMPT,JUDGE
from vibe_probe import REMOTE
HERE=Path(__file__).resolve().parent
# This quantization's <think> text wasn't extracted by the selected reasoning parser.
# Retain raw answer text, but do not save intermediate reasoning on longer tests.
REMOTE2=REMOTE.replace("'--reasoning-format','deepseek','--reasoning-budget','96'","'--reasoning-format','none'")
old="t=time.monotonic();payload={'model':'vibethinker-eval','temperature':0,'max_tokens':144,'messages':[{'role':'system','content':task['system']},{'role':'user','content':task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}"
new="""t=time.monotonic();reason=task['role']=='reasoning_judge';payload={'model':'vibethinker-eval','temperature':0.6 if reason else 0,'max_tokens':768 if reason else 8,'messages':[{'role':'user','content':task['system']+'\\n\\n'+task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}
  if not reason:payload['grammar']='root ::= '+('[FCU]' if task['role']=='judge' else '[FOARDSU]')
  else:payload['top_p']=0.95"""
assert REMOTE2.count(old)==1;REMOTE2=REMOTE2.replace(old,new).replace('timeout=30) as r:out=json.load(r)','timeout=85 if reason else 15) as r:out=json.load(r)')
old="row.update(content=m.get('content'),reasoning_chars=len(m.get('reasoning_content') or ''),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))"
new="""content=m.get('content') or '';row.update(content=content,reasoning_chars=len(m.get('reasoning_content') or ''),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))
   if reason:
    import re
    final=re.findall(r'FINAL:\\s*([FCU])\\b',content);row['content']=final[-1] if final and c.get('finish_reason')=='stop' else None;row['raw_chars']=len(content)"""
assert REMOTE2.count(old)==1;REMOTE2=REMOTE2.replace(old,new)
REASON='Compare the original requirement with the proposal. Explicitly check operand order, widths, and external effects. Do not invent unstated constraints. Reason as needed. At the very end write FINAL: F if faithful, FINAL: C if changed, or FINAL: U if abstained.'
def main():
 p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();cases=json.loads((HERE/'corpus.json').read_text());tasks=[{'id':c['id'],'role':'proposal','system':PROMPT,'user':c['source']} for c in cases]
 for ident,choice in [('reverse','D'),('missing_width','S'),('owner','O'),('sum','S')]:
  c=next(c for c in cases if c['id']==ident);u=json.dumps({'original':c['source'],'proposal':OPTIONS[choice]});tasks.append({'id':ident,'role':'judge','system':JUDGE,'user':u})
 for ident,choice in [('reverse','D'),('missing_width','S')]:
  c=next(c for c in cases if c['id']==ident);tasks.append({'id':ident,'role':'reasoning_judge','system':REASON,'user':json.dumps({'original':c['source'],'proposal':OPTIONS[choice]})})
 result={'mode':'CPU Q4, grammar constrained single-character outputs (greedy); separate user-only reasoning judge (temp .6, max 768)','events':[]};a.out.write_text(json.dumps(result,indent=2)+'\n');cmd=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',a.host,'timeout --signal=TERM --kill-after=10 210 python3 -u -c '+shlex.quote(REMOTE2)]
 with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
  proc.stdin.write(json.dumps({'tasks':tasks}));proc.stdin.close()
  for line in proc.stdout:
   e=json.loads(line);result['events'].append(e);a.out.write_text(json.dumps(result,indent=2)+'\n');print(line.rstrip(),flush=True)
  rc=proc.wait();result['exit_code']=rc;a.out.write_text(json.dumps(result,indent=2)+'\n')
  if rc:raise SystemExit(rc)
if __name__=='__main__':main()
