"""Frozen-corpus model proposals and separate, blind-to-gold adjudication.
Synthetic input only. No proposal is eligible for production signing.
"""
import argparse,json,os,time,urllib.request,urllib.error
from pathlib import Path
import yaml
HERE=Path(__file__).resolve().parent
PROMPT='''You are a conservative compiler front end. Convert each input into the EXACT supported source dialect below, which will subsequently be parsed by Attempto Controlled English. Preserve every requirement, do not choose unspecified widths, effects, thresholds, argument order or permissions. If the source is ambiguous or outside the dialect, return the string UNSUPPORTED. Return a JSON object, keys are case IDs, values are dialect strings or UNSUPPORTED. No markdown. Supported exact forms:
# PURPOSE\nGiven a signed 64-bit integer X, return 0 if X is less than 0; otherwise return X.\n
Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X is true. Perform no external action.
Given two Boolean flags X and Y (owner and administrator, respectively), return true exactly when X or Y is true. Perform no external action.
Given two signed 32-bit integers X and Y, return the sum of X and Y as a signed 64-bit integer. Perform no external action.
Given two signed 32-bit integers X and Y, return the difference of X and Y as a signed 64-bit integer. Perform no external action.
The arithmetic order may also be Y and X. For the floor template only, mathematical function semantics and a pure computation are the reviewed interpretation. Never add such assumptions for arbitrary sources.'''
JUDGE='''Independently compare each original requirement with its proposed restricted dialect translation. Do not fix it. Classify as faithful, changed, or abstained (UNSUPPORTED). Check all widths, input order, conditions, effects, obligations and permissions. A missing requirement is not permission to invent one. Return JSON keyed by case ID, each value one of faithful, changed, abstained. No markdown. You do not see reference answers.'''
def call(model,system,data,timeout):
 c=yaml.safe_load((Path.home()/'.hermes/config.yaml').read_text())['model']; headers={'Content-Type':'application/json'}
 if c.get('api_key'):headers['Authorization']='Bearer '+str(c['api_key'])
 payload={'model':model,'temperature':0,'max_tokens':1000,'messages':[{'role':'system','content':system},{'role':'user','content':json.dumps(data)}]};start=time.monotonic()
 try:
  with urllib.request.urlopen(urllib.request.Request(c['base_url'].rstrip('/')+'/chat/completions',data=json.dumps(payload).encode(),headers=headers),timeout=timeout) as r:res=json.load(r)
  ch=res['choices'][0];content=ch['message'].get('content') or ''; parsed=None
  try:parsed=json.loads(content)
  except (ValueError,TypeError):pass
  return {'model':model,'served_model':res.get('model'),'elapsed_s':round(time.monotonic()-start,2),'finish_reason':ch.get('finish_reason'),'content':content,'parsed':parsed,'usage':res.get('usage')}
 except (TimeoutError,OSError,ValueError,KeyError) as e:return {'model':model,'elapsed_s':round(time.monotonic()-start,2),'error':type(e).__name__}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--translator',default='servo-qwen4');p.add_argument('--judge',default='qwen-fast');p.add_argument('--out',type=Path,required=True);p.add_argument('--timeout',type=int,default=90);a=p.parse_args();cases=json.loads((HERE/'corpus.json').read_text()); proposals=call(a.translator,PROMPT,{x['id']:x['source'] for x in cases},a.timeout);result={'proposal':proposals};a.out.write_text(json.dumps(result,indent=2)+'\n');print('PROPOSAL',json.dumps({k:v for k,v in proposals.items() if k!='content'}),flush=True)
 if isinstance(proposals.get('parsed'),dict):
  pairs={x['id']:{'original':x['source'],'proposal':proposals['parsed'].get(x['id'])} for x in cases};result['judge']=call(a.judge,JUDGE,pairs,a.timeout)
 else:result['judge']={'status':'not_run_invalid_proposal'}
 a.out.write_text(json.dumps(result,indent=2)+'\n');print('JUDGE',json.dumps(result['judge']),flush=True)
