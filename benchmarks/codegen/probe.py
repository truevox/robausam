#!/usr/bin/env python3
"""Frozen formal contracts -> model-generated expression, no execution here."""
import argparse,json,shlex,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'fidelity'))
from vibe_probe import REMOTE
# Grammar constrains syntax only; arbitrary combinations of operators/variables
# are permitted. The model must synthesize the expression, not choose a template.
GRAMMAR='''root ::= conditional
conditional ::= disj (" if " disj " else " conditional)?
disj ::= conj (" or " conj)*
conj ::= neg (" and " neg)*
neg ::= "not " neg | cmp
cmp ::= add ((" == " | " != " | " < " | " <= " | " > " | " >= ") add)?
add ::= term ((" + " | " - ") term)*
term ::= "-" term | atom
atom ::= "a" | "b" | "0" | "1" | "2" | "True" | "False" | "(" conditional ")"'''
PROMPT='Implement the following pure mathematical function. Return ONLY a Python expression for the result, using input variables a and b (a only for unary). Integer arithmetic is mathematical, not wrapping. Use +, -, comparisons, Boolean not/and/or, and Python conditional expressions `value if condition else value`. No function definitions or calls. Match the formal contract for every valid input.'

def tasks():
	return [{'id':c['id'],'role':'codegen','system':PROMPT,'user':json.dumps({k:c[k] for k in ('inputs','output','requires','ensures')}),'grammar':GRAMMAR} for c in json.loads((HERE/'corpus.json').read_text())]

# Same isolated worker lifecycle as earlier, no permanent service.
VIBE=REMOTE.replace("'--reasoning-format','deepseek','--reasoning-budget','96'","'--reasoning-format','none'")
old="t=time.monotonic();payload={'model':'vibethinker-eval','temperature':0,'max_tokens':144,'messages':[{'role':'system','content':task['system']},{'role':'user','content':task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}"
new="t=time.monotonic();payload={'model':'vibethinker-eval','temperature':0,'max_tokens':96,'grammar':task['grammar'],'messages':[{'role':'user','content':task['system']+'\\n\\n'+task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}"
assert VIBE.count(old)==1;VIBE=VIBE.replace(old,new)
SERVO='''import json,sys,time,urllib.request
p=json.load(sys.stdin);base='http://127.0.0.1:15072';print(json.dumps({'type':'ready','model':'servo-qwen4'}),flush=True)
for task in p['tasks']:
 t=time.monotonic();row={'type':'result','id':task['id'],'role':'codegen'}
 try:
  payload={'model':'servo-qwen4','temperature':0,'max_tokens':96,'grammar':task['grammar'],'chat_template_kwargs':{'enable_thinking':False},'messages':[{'role':'user','content':task['system']+'\\n\\n'+task['user']}]}
  req=urllib.request.Request(base+'/v1/chat/completions',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
  with urllib.request.urlopen(req,timeout=45) as r:out=json.load(r)
  c=out['choices'][0];m=c['message'];row.update(content=m.get('content'),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))
 except Exception as e:row['error']=type(e).__name__
 row['elapsed_s']=round(time.monotonic()-t,2);print(json.dumps(row),flush=True)
 if row.get('error'):break
'''

def main():
	p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--model',choices=['vibe','servo'],required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
	remote=VIBE if a.model=='vibe' else SERVO;result={'model':a.model,'mode':'grammar-constrained expression synthesis, greedy, max 96 tokens','events':[]};a.out.write_text(json.dumps(result,indent=2)+'\n')
	cmd=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',a.host,'timeout --signal=TERM --kill-after=10 210 python3 -u -c '+shlex.quote(remote)]
	with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
		proc.stdin.write(json.dumps({'tasks':tasks()}));proc.stdin.close()
		for line in proc.stdout:
			e=json.loads(line);result['events'].append(e);a.out.write_text(json.dumps(result,indent=2)+'\n');print(line.rstrip(),flush=True)
		rc=proc.wait();result['exit_code']=rc;a.out.write_text(json.dumps(result,indent=2)+'\n')
		if rc:raise SystemExit(rc)
if __name__=='__main__':main()
