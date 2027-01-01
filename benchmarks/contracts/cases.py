"""Frozen specification pairs. These are not claims of verified implementations."""
from src.robausam.contracts import Contract as C, floor_contract, BOUNDS
I=('i64',); B=('bool',); min64,max64=BOUNDS['i64']
identity=C(I,I,post=('=','y0','x0'))
owner=C(('bool','bool'),B,post=('=','y0','x0'))
admin=C(('bool','bool'),B,post=('=','y0',('or','x0','x1')))

def cases():
	return [
		('stronger_output',C(I,I,post=('>=','y0',7)),floor_contract(10),'compatible'),
		('insufficient_output',C(I,I,post=('>=','y0',7)),floor_contract(5),'incompatible'),
		('different_floor',floor_contract(0),floor_contract(5),'incompatible'),
		('restricted_equivalence',C(I,I,pre=('>=','x0',10),post=('=','y0','x0')),floor_contract(10),'compatible'),
		('stronger_precondition',identity,C(I,I,pre=('>=','x0',0),post=identity.post),'incompatible'),
		('weaker_precondition',C(I,I,pre=('>=','x0',0),post=identity.post),identity,'compatible'),
		('contradictory_post',identity,C(I,I,post=False),'incompatible'),
		('empty_request',C(I,I,pre=False,post=identity.post),identity,'incompatible'),
		('partial_relation',C(I,I,post=True),C(I,I,post=('and',('>=','x0',0),('=','y0','x0'))),'incompatible'),
		('out_of_range',C(I,I,post=True),C(I,I,post=('=','y0',('+','x0',1))),'incompatible'),
		('bounded_increment',C(I,I,pre=('<','x0',max64),post=('=','y0',('+','x0',1))),C(I,I,post=('=','y0',('ite',('=','x0',max64),max64,('+','x0',1)))),'compatible'),
		('nondeterminism_allowed',C(I,I,post=('>=','y0',0)),C(I,I,post=('or',('=','y0',0),('=','y0',1))),'compatible'),
		('nondeterminism_forbidden',C(I,I,post=('=','y0',0)),C(I,I,post=('or',('=','y0',0),('=','y0',1))),'incompatible'),
		('owner_only',owner,admin,'incompatible'),
		('owner_only_exact',owner,owner,'compatible'),
		('boolean_restricted',C(('bool','bool'),B,pre=('not','x1'),post=owner.post),admin,'compatible'),
		('two_inputs',C(('i32','i32'),I,post=('=','y0',('+','x0','x1'))),C(('i32','i32'),I,post=('=','y0',('+','x1','x0'))),'compatible'),
		('two_outputs',C(I,( 'i64','bool'),post=('and',('=','y0','x0'),('=','y1',('>=','x0',0)))),C(I,('i64','bool'),post=('and',('=','y0','x0'),('=','y1',('not',('<','x0',0))))),'compatible'),
		('platform_mismatch',identity,C(I,I,post=identity.post,platform='wasm32'),'incompatible'),
		('forbidden_effect',identity,C(I,I,post=identity.post,effects=('network',)),'incompatible'),
		('state_not_modeled',C(I,I,effects=('network',)),C(I,I,effects=('network',)),'unsupported'),
		('unknown_operator',identity,C(I,I,post=('divide','y0','x0')),'unsupported'),
		('nonlinear',identity,C(I,I,post=('=','y0',('*','x0','x0'))),'unsupported'),
		('pre_references_output',identity,C(I,I,pre=('=','y0',0),post=identity.post),'unsupported'),
		('type_confusion',identity,C(I,I,post=('=','y0',True)),'unsupported'),
		('injection',identity,C(I,I,post=('=','y0','x0) (check-sat)')),'unsupported'),
	]
