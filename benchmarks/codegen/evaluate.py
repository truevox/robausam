#!/usr/bin/env python3
"""Untrusted expression -> typed AST -> Z3 implication -> Quod -> Rust -> oracle.
No model-generated Python is executed; only the supported typed AST is lowered.
"""
import argparse,ast,itertools,json,re,subprocess,sys,tempfile,time
from dataclasses import asdict,replace
from pathlib import Path
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]))
from src.robausam.contracts import Contract,BOUNDS,Solver,compatibility,prepare,expression,Unsupported
from src.robausam.source_build import emit,box,run,invoke
from src.robausam.registry import file_sha

def tuples(x):return tuple(map(tuples,x)) if isinstance(x,list) else x

def lower(text):
	if not isinstance(text,str) or len(text)>1024:raise ValueError('invalid expression length')
	root=ast.parse(text.strip(),mode='eval');nodes=list(ast.walk(root))
	if len(nodes)>128:raise ValueError('AST size limit')
	def visit(n):
		if isinstance(n,ast.Name) and n.id in ('a','b'):return {'a':'x0','b':'x1'}[n.id]
		if isinstance(n,ast.Constant) and (type(n.value) is bool or type(n.value) is int and 0<=n.value<=2):return n.value
		if isinstance(n,ast.BinOp) and type(n.op) in (ast.Add,ast.Sub):return ('+' if isinstance(n.op,ast.Add) else '-',visit(n.left),visit(n.right))
		if isinstance(n,ast.UnaryOp) and isinstance(n.op,ast.Not):return ('not',visit(n.operand))
		if isinstance(n,ast.UnaryOp) and isinstance(n.op,ast.USub):return ('-',0,visit(n.operand))
		if isinstance(n,ast.BoolOp) and type(n.op) in (ast.And,ast.Or):return ('and' if isinstance(n.op,ast.And) else 'or',*map(visit,n.values))
		if isinstance(n,ast.Compare) and len(n.ops)==len(n.comparators)==1:
			ops={ast.Eq:'=',ast.NotEq:'!=',ast.Lt:'<',ast.LtE:'<=',ast.Gt:'>',ast.GtE:'>='}
			if type(n.ops[0]) in ops:return (ops[type(n.ops[0])],visit(n.left),visit(n.comparators[0]))
		if isinstance(n,ast.IfExp):return ('ite',visit(n.test),visit(n.body),visit(n.orelse))
		raise ValueError('unsupported AST node: '+type(n).__name__)
	return visit(root.body)

def contract(c):return Contract(tuple(c['inputs']),(c['output'],),post=tuples(c['post']))

def proof(c,body,solver):
	r=contract(c);i,o,*_=prepare(r);typ,_=expression(body,i)
	if typ!=o['y0'][0]:raise ValueError('output type mismatch')
	return compatibility(r,replace(r,post=('=','y0',body)),solver)

ORACLES={'sum':lambda a,b:a+b,'reverse_difference':lambda a,b:b-a,'max':max,'min':min,'magnitude':abs,'exclusive_or':lambda a,b:a!=b,'implication':lambda a,b:not a or b,'floor_zero':lambda a:max(0,a)}

def native(c,body,args):
	request=contract(c);q=emit(request,body)
	with tempfile.TemporaryDirectory(prefix='robausam-codegen-') as t:
		work=Path(t);(work/'block.quod').write_text(q)
		log=box(work,['/usr/bin/sh','-c','/tools/quod build block.quod --target rust 2>&1'],[(args.quod,'/tools')])
		if not re.search(r'\b[1-9][0-9]* proof obligation\(s\) proved\b',log) or '1 of 1 contract(s) determine their result' not in log or re.search(r'\b(warning|unknown|timeout|rejected|failed|restating)\b',log,re.I):return {'status':'quod_rejected','proof':log.strip(),'quod':q}
		names=('a','b')[:len(request.inputs)];params=', '.join(n+': '+ty for n,ty in zip(names,request.inputs));actual=', '.join(n+' as i64' if ty=='i32' else n for n,ty in zip(names,request.inputs));(work/'lib.rs').write_text(f'#[path="block.rs"] mod block;\n#[no_mangle]\npub extern "C" fn robausam_call({params}) -> {request.outputs[0]} {{ block::capability({actual}) }}\n')
		run([args.rust,'--edition=2021','--crate-type=cdylib','--crate-name','robausam_codegen','-O','-C','strip=symbols','lib.rs','-o','capability.so'],cwd=work)
		def vals(t):
			if t=='bool':return [False,True]
			lo,hi=BOUNDS[t];return [lo,lo+1,-1,0,1,hi-1,hi]
		xs=list(itertools.product(*(vals(t) for t in request.inputs)));ys=invoke(work/'capability.so','robausam_call',request,xs);expected=[ORACLES[c['id']](*x) for x in xs]
		return {'status':'verified' if ys==expected else 'runtime_mismatch','proof':log.strip(),'quod':q,'artifact_sha256':file_sha(work/'capability.so'),'runtime_cases':len(xs),'inputs':xs,'outputs':ys,'expected':expected}

def main():
	p=argparse.ArgumentParser()
	for n in ('input','out','quod','rust'):p.add_argument('--'+n,type=Path,required=True)
	a=p.parse_args();s=Solver(a.quod/'z3');cases=json.loads((HERE/'corpus.json').read_text());r=json.loads(a.input.read_text());events={e['id']:e for e in r['events'] if e['type']=='result'};rows=[]
	for c in cases:
		e=events.get(c['id'],{});row={'id':c['id'],'elapsed_s':e.get('elapsed_s'),'proposal':e.get('content'),'status':'no_final_answer' if e else 'not_attempted'}
		if e.get('finish')=='stop' and isinstance(e.get('content'),str):
			try:
				body=lower(e['content']);row['ast']=body;pr=proof(c,body,s);row['compatibility']=pr;row['status']='contract_'+pr['status']
				if pr['status']=='compatible':row['native']=native(c,body,a);row['status']=row['native']['status']
			except (ValueError,SyntaxError,Unsupported) as exc:row.update(status='invalid_expression',error=str(exc))
			except (OSError,subprocess.SubprocessError) as exc:row.update(status='backend_error',error=str(exc)[:300],stderr=str(getattr(exc,'stderr',''))[:1000])
		rows.append(row);print(c['id'],row['status'],row.get('proposal'),flush=True)
	out={'model':r['model'],'rows':rows,'counts':{v:sum(x['status']==v for x in rows) for v in sorted({x['status'] for x in rows})},'runtime_cases':sum(x.get('native',{}).get('runtime_cases',0) for x in rows if x['status']=='verified'),'solver':{'version':s.version,'sha256':s.sha256},'limitations':'Tiny synthetic reviewed contracts, restricted scalar expression grammar, not general code generation. No signed model artifacts.'};a.out.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='rows'},indent=2))
if __name__=='__main__':main()
