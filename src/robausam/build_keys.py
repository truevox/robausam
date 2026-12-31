"""Conservative content-addressed build planning; not a semantic equivalence prover."""
from dataclasses import dataclass, field
import hashlib
import json
from typing import Mapping


def digest(kind, value):
	"""Hash exact, versioned JSON values. No fuzzy similarity or vector representation."""
	payload = json.dumps(["robausam-key-v1", kind, value], sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
	return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Block:
	name: str
	# Use only approved, lossless IR and explicit contract values, never an LLM summary.
	ir: object
	contract: object
	dependencies: tuple[str, ...] = ()
	# Opaque, inlined, or otherwise coupled dependencies require their full build keys.
	# Interface-only linkage is explicitly opted into per dependency, not assumed.
	interface_only: frozenset[str] = field(default_factory=frozenset)
	tests: object = None


@dataclass(frozen=True)
class Keys:
	contract: str
	build: str
	unit_verification: str
	integration: str


def plan(blocks: list[Block], *, toolchain: object, verification_policy: object, integration_tests: object = None) -> dict[str, Keys]:
	"""Compute keys in dependency order; invalid graphs fail closed.

	Toolchain includes target, ABI, compiler/IR/schema versions, dependency lock,
	build policy, sandbox assumptions and any relevant generator configuration.
	Verification policy includes verifier/checker versions, fixtures, and policy.
	Inputs are explicit caller-supplied JSON, not automatically discovered.
	Keys predict invalidation only: real reuse additionally needs verified artifact bytes.
	"""
	by_name = {b.name: b for b in blocks}
	if len(by_name) != len(blocks):
		raise ValueError("duplicate block name")
	result = {}
	visiting = set()

	def visit(name):
		if name in result:
			return result[name]
		if name in visiting:
			raise ValueError(f"cyclic dependency: {name}")
		if name not in by_name:
			raise ValueError(f"unknown dependency: {name}")
		b = by_name[name]
		if len(set(b.dependencies)) != len(b.dependencies) or not b.interface_only <= set(b.dependencies):
			raise ValueError(f"invalid dependency declaration: {name}")
		visiting.add(name)
		deps = {d: visit(d) for d in b.dependencies}
		contract = digest("contract", [name, b.contract, toolchain])
		inputs = {d: ["interface", k.contract] if d in b.interface_only else ["coupled", k.build] for d, k in deps.items()}
		build = digest("build", [name, b.ir, contract, inputs, toolchain])
		unit = digest("unit-verification", [build, b.tests, verification_policy])
		# Whole reachable implementation closure plus its unit verification inputs.
		integration = digest("integration", [build, unit, {d: k.integration for d, k in deps.items()}, integration_tests, verification_policy])
		result[name] = Keys(contract, build, unit, integration)
		visiting.remove(name)
		return result[name]

	for name in sorted(by_name):
		visit(name)
	return result


def changes(old: Mapping[str, Keys], new: Mapping[str, Keys]) -> dict[str, list[str]]:
	return {field: sorted(n for n, k in new.items() if n not in old or getattr(old[n], field) != getattr(k, field)) for field in ("contract", "build", "unit_verification", "integration")}


def artifact_matches(data: bytes, recorded_sha256: str) -> bool:
	"""Integrity only; does not establish trust, certification, or semantic correctness."""
	return hashlib.sha256(data).hexdigest() == recorded_sha256
