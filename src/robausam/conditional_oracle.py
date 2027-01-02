"""Independent runtime oracle for bounded, reviewed conditional source.

Parse branch and condition clauses by fixed separators, not the compiler's
regex, ACE representation or typed AST. No evaluation of arbitrary text.
"""
import itertools
import operator

def cases(source):
	header,tail=source.strip().split(', return ',1)
	yes,tail=tail.split(' if ',1)
	condition,tail=tail.split('; otherwise return ',1)
	no,output=tail.split(' as a ',1)
	if output not in ('signed 64-bit integer. Perform no external action.','Boolean. Perform no external action.'):raise ValueError('oracle output')
	left,comparison,right,=condition.replace(' is ',' ').replace(' than ',' ').split()
	compare={'less':operator.lt,'greater':operator.gt}[comparison]
	if header=='Given a signed 64-bit integer X':
		k=int(right);xs=[(x,) for x in sorted({-2**63,-1,0,1,k-1,k,k+1,2**63-1})]
	elif header=='Given two signed 32-bit integers X and Y':
		xs=list(itertools.product([-2**31,-2**31+1,-1,0,1,2**31-2,2**31-1],repeat=2))
	else:raise ValueError('oracle input')
	def evaluate(v,env):
		if v in env:return env[v]
		if v=='true':return True
		if v=='false':return False
		if v.isdecimal():return int(v)
		a,op,b=v.split();return {'+':operator.add,'-':operator.sub}[op](env[a],env[b])
	outputs=[]
	for row in xs:
		env=dict(zip(('X','Y'),row))
		outputs.append(evaluate(yes if compare(evaluate(left,env),evaluate(right,env)) else no,env))
	return xs,outputs
