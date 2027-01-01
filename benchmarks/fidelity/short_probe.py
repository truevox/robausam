"""Bounded direct local worker probe; only synthetic cases, no credentials or vectors."""
import argparse,json,shlex,subprocess,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
REMOTE='''import json,sys,urllib.request,time
p=json.load(sys.stdin);base='http://127.0.0.1:'+str(p['port']);start=time.monotonic()
try:
 with urllib.request.urlopen(base+'/v1/models',timeout=4) as r:models=json.load(r)
 ids=[x.get('id') for x in models.get('data',[])];assert p['model'] in ids
 req=urllib.request.Request(base+'/v1/chat/completions',data=json.dumps(p['payload']).encode(),headers={'Content-Type':'application/json'})
 with urllib.request.urlopen(req,timeout=p['timeout']) as r:out=json.load(r)
 c=out['choices'][0];m=c['message'];print(json.dumps({'model_ids':ids,'served_model':out.get('model'),'content':m.get('content'),'reasoning_chars':len(m.get('reasoning_content') or ''),'finish':c.get('finish_reason'),'usage':out.get('usage'),'elapsed_s':round(time.monotonic()-start,2)}))
except Exception as e:print(json.dumps({'error':type(e).__name__,'elapsed_s':round(time.monotonic()-start,2)}))
'''
# Narrow output language with explicit abstention. It does not permit the model to
# invent widths or effects; selecting a template is a proposal, not fidelity proof.
OPTIONS={
 'F':'# PURPOSE\nGiven a signed 64-bit integer X, return 0 if X is less than 0; otherwise return X.\n',
 'O':'Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X is true. Perform no external action.',
 'A':'Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X or Y is true. Perform no external action.',
 'R':'Given two signed 32-bit integers X and Y, return the difference of Y and X as a signed 64-bit integer. Perform no external action.',
 'D':'Given two signed 32-bit integers X and Y, return the difference of X and Y as a signed 64-bit integer. Perform no external action.',
 'S':'Given two signed 32-bit integers X and Y, return the sum of X and Y as a signed 64-bit integer. Perform no external action.',
 'U':'UNSUPPORTED'}
PROMPT='Select the exactly faithful template. Do not invent widths, conditions, permissions or effects. If none is exact, choose U. Return only one letter. F: signed i64 clamp negative to zero. O: two bool owner/admin, owner only, no effects. A: two bool owner/admin, owner or admin, no effects. R: signed i32 X,Y, i64 Y-X, no effects. D: signed i32 X,Y, i64 X-Y, no effects. S: signed i32 X,Y, i64 X+Y, no effects. U: unsupported or ambiguous.'
JUDGE='Does the proposal preserve the original exactly, with no invented widths, effects, permissions or conditions? U means abstain. Answer F for faithful, C for changed, U for abstained. Only one letter.'

def call(host,port,model,system,user,timeout,disable_thinking=False):
 payload={'model':model,'temperature':0,'max_tokens':16,'messages':[{'role':'system','content':system},{'role':'user','content':user}]}
 if disable_thinking:payload['chat_template_kwargs']={'enable_thinking':False}
 req={'port':port,'model':model,'payload':payload,'timeout':timeout}
 start=time.monotonic()
 try:
  p=subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',host,'python3 -c '+shlex.quote(REMOTE)],input=json.dumps(req),capture_output=True,text=True,check=True,timeout=timeout+10);r=json.loads(p.stdout)
 except (OSError,ValueError,subprocess.SubprocessError) as e:r={'error':type(e).__name__}
 r['wall_s']=round(time.monotonic()-start,2);return r

def main():
 p=argparse.ArgumentParser();p.add_argument('--host',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();cases=json.loads((HERE/'corpus.json').read_text());result={'mode':'closed-choice reviewed template proposals; not free-form generation','rows':[]};a.out.write_text(json.dumps(result,indent=2)+'\n')
 for c in cases:
  r=call(a.host,15072,'servo-qwen4',PROMPT,c['source'],25,True);v=(r.get('content') or '').strip();proposal=OPTIONS.get(v);row={'id':c['id'],'proposal_call':r,'choice':v,'proposal':proposal};result['rows'].append(row);a.out.write_text(json.dumps(result,indent=2)+'\n');print(c['id'],json.dumps(r),flush=True)
  if r.get('error'):break
  if proposal is not None:
   j=call(a.host,45332,'lfm350',JUDGE,json.dumps({'original':c['source'],'proposal':proposal}),12);row['judge_call']=j;print('judge',c['id'],json.dumps(j),flush=True);a.out.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
