"""Isolated CPU-only VibeThinker comparison. Server lifetime bound to remote probe."""
import argparse,json,shlex,subprocess,time
from pathlib import Path
from short_probe import OPTIONS,PROMPT,JUDGE
HERE=Path(__file__).resolve().parent
REMOTE='''import hashlib,json,os,pathlib,subprocess,sys,time,urllib.request
p=json.load(sys.stdin);d=pathlib.Path('/opt/robausam-vibethinker-eval');model=d/'VibeThinker-3B.Q4_K_M.gguf';expected='6b2d4e6983180dd2d02396686fb0bbeaecad2a47193ec78e011254ee6f7207cc'
with model.open('rb') as f: assert hashlib.file_digest(f,'sha256').hexdigest()==expected
assert '15983' not in subprocess.check_output(['ss','-ltnH'],text=True)
exe='/opt/llama-moe-cache-eval-34224/build/bin/llama-server';base='http://127.0.0.1:15983'
args=['nice','-n','10',exe,'-m',str(model),'--host','127.0.0.1','--port','15983','--alias','vibethinker-eval','--device','none','-ngl','0','--no-op-offload','--fit','off','-c','2048','-np','1','-t','4','-tb','4','--no-webui','--reasoning-format','deepseek','--reasoning-budget','96']
env=dict(os.environ,CUDA_VISIBLE_DEVICES='');log=d/'benchmark-server.log';start=time.monotonic();proc=None
try:
 with log.open('w') as f:proc=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,env=env)
 for i in range(80):
  if proc.poll() is not None:raise RuntimeError('server exited; inspect benchmark-server.log')
  try:
   with urllib.request.urlopen(base+'/health',timeout=1) as r:
    if json.load(r).get('status')=='ok':break
  except Exception:pass
  time.sleep(.5)
 else:raise RuntimeError('startup timeout')
 print(json.dumps({'type':'ready','startup_s':round(time.monotonic()-start,2),'model_sha256':expected,'flags':args[3:],'llama_version':subprocess.run([exe,'--version'],capture_output=True,text=True,timeout=5).stderr.strip()[-300:]}),flush=True)
 for task in p['tasks']:
  t=time.monotonic();payload={'model':'vibethinker-eval','temperature':0,'max_tokens':144,'messages':[{'role':'system','content':task['system']},{'role':'user','content':task['user']}]};row={'type':'result','id':task['id'],'role':task['role']}
  try:
   req=urllib.request.Request(base+'/v1/chat/completions',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
   with urllib.request.urlopen(req,timeout=30) as r:out=json.load(r)
   c=out['choices'][0];m=c['message'];row.update(content=m.get('content'),reasoning_chars=len(m.get('reasoning_content') or ''),finish=c.get('finish_reason'),served_model=out.get('model'),usage=out.get('usage'),timings=out.get('timings'))
  except Exception as e:row['error']=type(e).__name__
  row['elapsed_s']=round(time.monotonic()-t,2);print(json.dumps(row),flush=True)
  if row.get('error'):break
finally:
 if proc is not None and proc.poll() is None:
  proc.terminate()
  try:proc.wait(timeout=8)
  except subprocess.TimeoutExpired:proc.kill();proc.wait()
 print(json.dumps({'type':'cleanup','server_stopped':proc is None or proc.poll() is not None,'wall_s':round(time.monotonic()-start,2)}),flush=True)
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();cases=json.loads((HERE/'corpus.json').read_text());tasks=[{'id':c['id'],'role':'proposal','system':PROMPT,'user':c['source']} for c in cases]
 # Same two incorrect proposals the earlier small judge falsely approved, plus two valid controls.
 for ident,choice in [('reverse','D'),('missing_width','S'),('owner','O'),('sum','S')]:
  c=next(c for c in cases if c['id']==ident);tasks.append({'id':ident,'role':'judge','system':JUDGE,'user':json.dumps({'original':c['source'],'proposal':OPTIONS[choice]})})
 result={'mode':'CPU Q4_K_M, same closed-choice prompt, 96 thinking-token budget, 144 total cap','events':[]};a.out.write_text(json.dumps(result,indent=2)+'\n')
 cmd=['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',a.host,'timeout --signal=TERM --kill-after=10 220 python3 -u -c '+shlex.quote(REMOTE)]
 with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
  proc.stdin.write(json.dumps({'tasks':tasks}));proc.stdin.close()
  for line in proc.stdout:
   event=json.loads(line);result['events'].append(event);a.out.write_text(json.dumps(result,indent=2)+'\n');print(line.rstrip(),flush=True)
  rc=proc.wait();result['exit_code']=rc;a.out.write_text(json.dumps(result,indent=2)+'\n')
  if rc:raise SystemExit(rc)
if __name__=='__main__':main()
