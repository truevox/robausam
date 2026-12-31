#!/usr/bin/env python3
"""Synthetic retrieval comparison. Never persist or print embeddings."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import shlex
import statistics
import subprocess
import time

HERE=Path(__file__).resolve().parent
REMOTE='''import json, sys, urllib.request
p=json.load(sys.stdin)
base='http://127.0.0.1:18120'
with urllib.request.urlopen(base+'/health',timeout=5) as r: h=json.load(r)
assert h['model']=='google/embeddinggemma-2' and h['dimensions']==768 and h['revision']=='f9972ac22e696a105c482202646979e33e4b5a1e' and h['status']=='ok'
req=urllib.request.Request(base+'/v1/embeddings',data=json.dumps({'model':'embeddinggemma-2','input':p['texts'],'input_type':p['role']}).encode(),headers={'Content-Type':'application/json'})
with urllib.request.urlopen(req,timeout=90) as r: a=json.load(r)
assert a['model']=='embeddinggemma-2'
print(json.dumps({'health':h,'data':a['data']}))
'''

def embed(host,texts,role):
	start=time.monotonic()
	p=subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',host,'python3 -c '+shlex.quote(REMOTE)],input=json.dumps({'texts':texts,'role':role}),capture_output=True,text=True,timeout=110,check=True)
	r=json.loads(p.stdout); rows=sorted(r['data'],key=lambda x:x['index']); assert [x['index'] for x in rows]==list(range(len(texts)))
	vectors=[x['embedding'] for x in rows]
	assert all(len(v)==768 and all(math.isfinite(x) for x in v) and sum(x*x for x in v)>0 for v in vectors)
	return vectors,r['health'],round((time.monotonic()-start)*1000,2)


def tokens(s): return re.findall(r'[a-z0-9]+',s.lower())


def bm25(q,docs):
	counts=[Counter(tokens(d['text'])) for d in docs]; lens=[sum(c.values()) for c in counts]; avg=sum(lens)/len(lens); terms=set(tokens(q['text'])); n=len(docs)
	return {d['id']:sum(math.log(1+(n-sum(t in c for c in counts)+.5)/(sum(t in c for c in counts)+.5))*counts[i][t]*2.2/(counts[i][t]+1.2*(.25+.75*lens[i]/avg)) for t in terms) for i,d in enumerate(docs)}


def compatible(q,d): return (q['input'],q['output'])==(d['input'],d['output']) and set(d['effects'])<=set(q['effects'])


def rank(scores):return sorted(scores,key=lambda k:(-scores[k],k))


def cosine(a,b):return sum(x*y for x,y in zip(a,b))/math.sqrt(sum(x*x for x in a)*sum(y*y for y in b))


def metrics(rows,method):
	positive=[r for r in rows if r['relevant']]; ranks=[r['rankings'][method] for r in positive]
	def recall(k):return round(statistics.mean(len(set(rr[:k])&set(r['relevant']))/len(r['relevant']) for rr,r in zip(ranks,positive)),4)
	return {'queries':len(positive),'recall@1':recall(1),'recall@3':recall(3),'recall@5':recall(5),'top1_hit_rate':round(statistics.mean(bool(rr and rr[0] in r['relevant']) for rr,r in zip(ranks,positive)),4),'mrr':round(statistics.mean(next((1/i for i,x in enumerate(rr,1) if x in r['relevant']),0) for rr,r in zip(ranks,positive)),4),'mean_candidates':round(statistics.mean(len(rr) for rr in ranks),2),'no_match_query_candidates':[len(r['rankings'][method]) for r in rows if not r['relevant']]}


def main():
	p=argparse.ArgumentParser();p.add_argument('--host',required=True,help='authorized SSH host of direct EG2 CPU worker');p.add_argument('--out',type=Path,required=True);args=p.parse_args()
	raw=(HERE/'corpus.json').read_bytes();c=json.loads(raw);docs=c['documents'];qs=c['queries']; ids={d['id'] for d in docs};assert len(ids)==len(docs); assert all(set(q['relevant'])<=ids for q in qs)
	dv,health,dt=embed(args.host,[d['text'] for d in docs],'document');qv,h2,qt=embed(args.host,[q['text'] for q in qs],'query');assert health['revision']==h2['revision']
	rows=[];start=time.monotonic()
	for q,vec in zip(qs,qv):
		lex=bm25(q,docs); eg={d['id']:cosine(vec,v) for d,v in zip(docs,dv)}; allowed={d['id'] for d in docs if compatible(q,d)}; assert set(q['relevant'])<=allowed
		lr,er=rank(lex),rank(eg); hybrid={k:1/(60+lr.index(k)+1)+1/(60+er.index(k)+1) for k in ids}; hr=rank(hybrid)
		rows.append({'id':q['id'],'relevant':q['relevant'],'rankings':{'lexical':lr,'eg2':er,'hybrid':hr,'structured':sorted(allowed),'structured_lexical':[k for k in lr if k in allowed],'structured_eg2':[k for k in er if k in allowed],'structured_hybrid':[k for k in hr if k in allowed]}})
	# Only ranked IDs, aggregate scores and timings are saved. No vectors or raw cosine arrays.
	methods=list(rows[0]['rankings']);result={'corpus_sha256':hashlib.sha256(raw).hexdigest(),'documents':len(docs),'queries':len(qs),'model':health,'document_batch_ms':dt,'query_batch_ms':qt,'ranking_ms':round((time.monotonic()-start)*1000,2),'metrics':{m:metrics(rows,m) for m in methods},'rows':rows,'limitations':'Synthetic manually labeled descriptions; structured means signature/effect filter only; relevance labels are not formal proofs. No saved vectors. EG2 cannot authorize reuse.'}
	del dv,qv
	args.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='rows'},indent=2))
if __name__=='__main__':main()
