"""Frontier-authored pure obligation construction proposal."""
import json
import sys


def obligations(p):
	def and_(*terms):return '(and '+' '.join(terms)+')' if len(terms)>1 else terms[0] if terms else 'true'
	def negate(term):return '(not '+term+')'
	i,o=p['inputs'],p['outputs'];base=and_(p['input_domain'],p['request_pre']);candidate=p['candidate_post'];output=p['output_domain'];cp=p['candidate_pre'];rq=p['request_post']
	bind=' '.join('('+name+' '+sort+')' for name,sort,_ in o)
	exists='(exists ('+bind+') '+and_(output,candidate)+')'
	# Assemble each query from declarative data, in contract policy order.
	return [
		['request_nonempty',i,base,'sat','empty request domain'],
		['precondition_coverage',i,and_(base,negate(cp)),'unsat','candidate rejects an allowed input'],
		['candidate_totality',i,and_(base,negate(exists)),'unsat','candidate has no permitted output for some input'],
		['postcondition_implication',i+o,and_(base,cp,output,candidate,negate(rq)),'unsat','candidate permits a forbidden output'],
	]


def main():
	items=json.load(sys.stdin);json.dump([obligations(p) for p in items],sys.stdout,ensure_ascii=False,allow_nan=False,separators=(',',':'));sys.stdout.write('\n')
if __name__=='__main__':main()
