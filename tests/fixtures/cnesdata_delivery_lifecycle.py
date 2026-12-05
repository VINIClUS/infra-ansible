"""Frozen synthetic #499 v4 contract vectors; not provenance or live acceptance.

Source package606daf93; session-vectors schema v2 and caller-vectors schema v4.
Only immutable inputs and independently reviewed expected bytes/digests below.
Vectors matched CnesData develop f06cc7dd (#503) while the caller ref was develop; d58a7e4f is a synthetic binding value.
Amendment infra-ansible#55/6993274712 moves the caller ref to refs/heads/main: the ref, the canonical bytes and the digests
of every CALLER_VECTORS entry were recomputed from the canonical JSON text with hashlib (not by the codec under test). The
CnesData counterpart re-matches when its own delivery (R3) lands.
"""

MODE_SESSION_VECTORS = [{'alias': 'mode_seed',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'unit-seed',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'unit',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"unit-seed","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"unit","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'unit-seed',
  'session_name': 'mc-us-48b7d736784048cbc38012c80ccfca7b9d4b4882',
  'sha256': '48b7d736784048cbc38012c80ccfca7b9d4b4882637997e54ec28b4fcc8ffbab'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'unit-start',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'unit',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"unit-start","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"unit","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'unit-start',
  'session_name': 'mc-ux-bef725d100de2341734a37bba58e966a10251fd8',
  'sha256': 'bef725d100de2341734a37bba58e966a10251fd841ec95fe1487b2630dc81609'},
 {'alias': 'mode_observe',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'unit-observe',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'unit',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"unit-observe","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"unit","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'unit-observe',
  'session_name': 'mc-uo-bc5abb91dec9c2e5711c7806eb673258de3682fe',
  'sha256': 'bc5abb91dec9c2e5711c7806eb673258de3682fe3ec16cb6b2e8be6409105216'},
 {'alias': 'mode_seed',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'recovery-seed',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'recovery',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"recovery-seed","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"recovery","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'recovery-seed',
  'session_name': 'mc-rs-286077e480bfd6c77c80e132d9e950cd2c07d105',
  'sha256': '286077e480bfd6c77c80e132d9e950cd2c07d10580770eec4bdcd9eca223f0e2'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'recovery-start',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'recovery',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"recovery-start","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"recovery","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'recovery-start',
  'session_name': 'mc-rx-c1c6960e3e734ad331bfb47528906086ee4ca3bc',
  'sha256': 'c1c6960e3e734ad331bfb47528906086ee4ca3bc6312b76636ae0bb4d3b3bad2'},
 {'alias': 'mode_observe',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'recovery-observe',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'recovery',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"recovery-observe","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"recovery","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'recovery-observe',
  'session_name': 'mc-ro-af7e35d324b6a430776faf51f32c112db8aed960',
  'sha256': 'af7e35d324b6a430776faf51f32c112db8aed9604b1ff69d4419fb78fc33e4b4'},
 {'alias': 'mode_audit_launch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'audit-start',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'audit',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"audit-start","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"audit","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'audit-start',
  'session_name': 'mc-ax-cd2004f9e918765cf56d5797f0b3101f9433b888',
  'sha256': 'cd2004f9e918765cf56d5797f0b3101f9433b8882b8a7d09fbf7f9df7450c7bd'},
 {'alias': 'mode_observe',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'promotion',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'audit-observe',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'audit',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"promotion","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"audit-observe","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"audit","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'audit-observe',
  'session_name': 'mc-ao-12ee7d2484ce90df9bc40584f3e56779440bf97a',
  'sha256': '12ee7d2484ce90df9bc40584f3e56779440bf97a13950753480cadf012aa9d1c'},
 {'alias': 'mode_seed',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-seed',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-seed","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-seed',
  'session_name': 'mc-ds-e6ebde6489261e90128fed2f1f93d7d13b179888',
  'sha256': 'e6ebde6489261e90128fed2f1f93d7d13b17988880682f685ce5570220aff82b'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-unit-start',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-unit-start","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-unit-start',
  'session_name': 'mc-dx-e5378128c0d476162d552926b77f224fcd0d74ca',
  'sha256': 'e5378128c0d476162d552926b77f224fcd0d74caa97493dfb66cc429f3ff7aee'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-recovery-start',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-recovery-start","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-recovery-start',
  'session_name': 'mc-dr-8b56470988e738bdb25672fe033332012284dd72',
  'sha256': '8b56470988e738bdb25672fe033332012284dd72336258f454c57184b490734a'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-hang-first',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-hang-first","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-hang-first',
  'session_name': 'mc-h1-4944bc2baa8170d2afe9667ada4fd2b79bb3b6c4',
  'sha256': '4944bc2baa8170d2afe9667ada4fd2b79bb3b6c46cd45120f3357277fa6555c3'},
 {'alias': 'mode_dispatch',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-hang-second',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-hang-second","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-hang-second',
  'session_name': 'mc-h2-927b46e5ff825cef9dca498c5388b0f1483f301c',
  'sha256': '927b46e5ff825cef9dca498c5388b0f1483f301c200143840a10d9329639227f'},
 {'alias': 'mode_observe',
  'binding': {'activation_sha256': '3333333333333333333333333333333333333333333333333333333333333333',
              'context_kind': 'readiness',
              'context_manifest_sha256': '5555555555555555555555555555555555555555555555555555555555555555',
              'generation': 7,
              'operation': 'drill-observe',
              'owner_sha256': '4444444444444444444444444444444444444444444444444444444444444444',
              'phase': 'readiness',
              'product_source_closure_sha256': '1111111111111111111111111111111111111111111111111111111111111111',
              'product_source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
              'release_id': 'r-vector-499',
              'repository': 'VINIClUS/CnesData',
              'run_attempt': 1,
              'run_id': 4990001,
              'schema_version': 2,
              'shared_source_closure_sha256': '2222222222222222222222222222222222222222222222222222222222222222',
              'shared_source_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3'},
  'canonical_utf8': '{"activation_sha256":"3333333333333333333333333333333333333333333333333333333333333333","context_kind":"readiness","context_manifest_sha256":"5555555555555555555555555555555555555555555555555555555555555555","generation":7,"operation":"drill-observe","owner_sha256":"4444444444444444444444444444444444444444444444444444444444444444","phase":"readiness","product_source_closure_sha256":"1111111111111111111111111111111111111111111111111111111111111111","product_source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","release_id":"r-vector-499","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990001,"schema_version":2,"shared_source_closure_sha256":"2222222222222222222222222222222222222222222222222222222222222222","shared_source_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3"}\n',
  'operation': 'drill-observe',
  'session_name': 'mc-do-43d216179aad340e4e25cd046e4d3d88e3242cd2',
  'sha256': '43d216179aad340e4e25cd046e4d3d88e3242cd2db665b2f0c1a45e6fb7ee441'}]

CALLER_VECTORS = [{'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'cc7abcfdcc631c2baf193c4a84253175dc3ad89e608637155356f63f2bde4fcc',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': False,
  'name': 'promotion-valid',
  'valid_pair': True},
 {'caller_binding_canonical_utf8': '{"application_purpose":"mode-readiness-drill","context_kind":"readiness","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/readiness-production.yml"}\n',
  'caller_binding_sha256': '4f363b7bb94dc95471a295c42877aa885038c8ed9c6191d0e6209e319a53829d',
  'input': {'application_purpose': 'mode-readiness-drill',
            'context_kind': 'readiness',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/readiness-production.yml'},
  'invalid_reject_before_sts': False,
  'name': 'readiness-valid',
  'valid_pair': True},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/readiness-production.yml"}\n',
  'caller_binding_sha256': '3c22a5723c23befa92649157bb1fec90be19da0e4188ebab996e1d32b4c5c959',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/readiness-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'promotion-crossed',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"mode-readiness-drill","context_kind":"readiness","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'b31e4f5e05a6dbfa15264739d54d040f9fde2de4d775f820e8deea89e62d7233',
  'input': {'application_purpose': 'mode-readiness-drill',
            'context_kind': 'readiness',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'readiness-crossed',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/other.yml"}\n',
  'caller_binding_sha256': '3066841b11c799feb7b476bcf18c1d8ed750f18dc89e435f967b60de49977be4',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/other.yml'},
  'invalid_reject_before_sts': True,
  'name': 'third-workflow',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"readiness","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': '84bea8481dda3c1fb48f737c0e55cdd1e759a404bd126c106f07345cb2d8fa29',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'readiness',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'context-crossed',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"maintenance","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'caa9f3fc3a9bbc0d745460fa3452568d96ac2bf8dd78041de023d0eef0d2f1e9',
  'input': {'application_purpose': 'maintenance',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'third-purpose',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'cc7abcfdcc631c2baf193c4a84253175dc3ad89e608637155356f63f2bde4fcc',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'push',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'event-push',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/develop","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'd776290e168e3a17edadaa3849be9fc970e2aff3c204c1da71dde93007e128a1',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/develop',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'wrong-ref',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"staging","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': '00cd993f6001e4a9f184c413cf490f45458fa4eebc6e8c46e0127cac41d1d548',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'staging',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'wrong-environment',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'f5aa95b23c385097956c8c7c3a42d6a70e9f6abecec6b29abb4f0c3f990ee872',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 4,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'wrong-reusable',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"promotion","context_kind":"promotion","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/promote-production.yml"}\n',
  'caller_binding_sha256': 'cc7abcfdcc631c2baf193c4a84253175dc3ad89e608637155356f63f2bde4fcc',
  'input': {'application_purpose': 'promotion',
            'context_kind': 'promotion',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 2,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/promote-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'fragment-v2',
  'valid_pair': False},
 {'caller_binding_canonical_utf8': '{"application_purpose":"mode-readiness-drill","context_kind":"readiness","environment":"production","producer_source_closure_sha256":"6666666666666666666666666666666666666666666666666666666666666666","producer_workflow_sha":"2e51aaa560372679a54002788d80d46ad4fee5b3","ref":"refs/heads/main","repository":"VINIClUS/CnesData","run_attempt":1,"run_id":4990003,"source_sha":"d58a7e4fd17c8a8128841e545428ab020ada1f88","workflow_path":".github/workflows/readiness-production.yml"}\n',
  'caller_binding_sha256': '4f363b7bb94dc95471a295c42877aa885038c8ed9c6191d0e6209e319a53829d',
  'input': {'application_purpose': 'mode-readiness-drill',
            'context_kind': 'readiness',
            'environment': 'production',
            'event': 'workflow_dispatch',
            'fragment_version': 1,
            'producer_source_closure_sha256': '6666666666666666666666666666666666666666666666666666666666666666',
            'producer_workflow_sha': '2e51aaa560372679a54002788d80d46ad4fee5b3',
            'ref': 'refs/heads/main',
            'repository': 'VINIClUS/CnesData',
            'run_attempt': 1,
            'run_id': 4990003,
            'source_sha': 'd58a7e4fd17c8a8128841e545428ab020ada1f88',
            'workflow_path': '.github/workflows/readiness-production.yml'},
  'invalid_reject_before_sts': True,
  'name': 'fragment-v1',
  'valid_pair': False}]



def mode_source_case():
    """Synthetic closed-Deny source case; tests source binding, never readiness."""
    import json
    aliases = ("mode_seed", "mode_dispatch", "mode_audit_launch", "mode_observe")
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    changes, configured, blocks = [], [], []
    for alias in aliases:
        role_name = "cnesdata-prod-" + alias.replace("_", "-")
        for kind in ("aws_iam_role", "aws_iam_role_policy"):
            local = kind + "." + alias
            name = role_name + ("-runtime" if kind == "aws_iam_role_policy" else "")
            value = {"name": name}
            expressions = {"name": {"constant_value": name}}
            extra = 'assume_role_policy = jsonencode(' + json.dumps(policy) + ')'
            if kind == "aws_iam_role_policy":
                value.update(role=role_name, policy=json.dumps(policy))
                expressions.update(role={"references": ["aws_iam_role." + alias + "[0].name"]}, policy={"constant_value": json.dumps(policy, sort_keys=True, separators=(",", ":"))})
                extra = f'role = aws_iam_role.{alias}[0].name\npolicy = jsonencode({json.dumps(policy)})'
            blocks.append(f'resource "{kind}" "{alias}" {{\ncount = 1\nname = "{name}"\n{extra}\n}}')
            configured.append({"address": local, "count_expression": {"constant_value": 1}, "expressions": expressions})
            changes.append({"address": "module.runtime_iam." + local + "[0]", "mode": "managed", "type": kind,
                            "change": {"actions": ["create"], "before": None, "after": value, "after_unknown": {}}})
    sources = {"infra/opentofu/env/prod/main.tf": b'module "runtime_iam" { source = "../../modules/runtime-iam" }',
               "infra/opentofu/modules/runtime-iam/mode-canary.tf": "\n".join(blocks).encode()}
    inputs = {"mode_canary": {"fixture_only": True}}
    plan = {"variables": {"shared_outputs": {"value": {"account_id": "111122223333"}}, "mode_canary": {"value": inputs["mode_canary"]}},
            "resource_changes": changes, "configuration": {"root_module": {"module_calls": {"runtime_iam": {
                "source": "../../modules/runtime-iam", "module": {"resources": configured}}}}}}
    return plan, sources, inputs


# Ratified wire v2 codec-only vectors; these are not semantic admission manifests.
MODE_CONTEXT_CODEC_VECTORS = [{'canonical_utf8': '{"label":"ação","schema_version":2}\n', 'scope': 'codec-only; semantic manifest acceptance not asserted', 'sha256': '5c5791a8324903d5a5ba10f3ff8f58dea87214151cc6407f1001d3beb004e27d'}, {'canonical_utf8': '{"owner":{"run_attempt":1,"run_id":123},"schema_version":2}\n', 'scope': 'codec-only; semantic manifest acceptance not asserted', 'sha256': '9b3238c6a46c92bf0d9e004123c200f98d26b8cdb09a7c76f618de7c35c64582'}]


# IAM GetRole returns the provider default_tags too (state tags_all), not only the resource tags.
FENCE_PROVIDER_DEFAULT_TAGS = {"ManagedBy": "opentofu", "Owner": "owner-fixture", "Project": "cnesdata", "Environment": "prod"}


def fence_projection_case(*, probe=False):
    """Synthetic current plan/state; exact integrated promotion.tf, finite HCL inputs.

    This tests resolver mechanics, not a real applied product or native plan.
    The real source target is ed2f29d9cebba252087bee28e3089d9ee44de8ca.
    """
    from tools.cnesdata_delivery import contract as c
    from tools.cnesdata_delivery.iam_expression import Budget, Evaluator, attributes, parse, reference_sets, source_blocks
    from fixtures.cnesdata_iam_sources import symbolic_state
    account = "111122223333"
    principal = f"arn:aws:iam::{account}:role/cnesdata-prod-application"
    table = f"arn:aws:dynamodb:us-east-2:{account}:table/cnesdata-prod-control-plane"
    role_address = "module.runtime_iam.aws_iam_role.promotion_fence_operator[0]"
    policy_address = "module.runtime_iam.aws_iam_role_policy.promotion_fence_operator[0]"
    table_address = "module.control_plane.aws_dynamodb_table.control_plane"
    # Product wiring: the control table is a product resource, not a shared_outputs leaf.
    root = b'''module "control_plane" {
      source = "../../modules/control-plane"
      table_name = "cnesdata-prod-control-plane"
    }
    module "runtime_iam" {
      source = "../../modules/runtime-iam"
      name_prefix = "cnesdata-prod"
      canary = { release_id = var.canary_release_id, trusted_principal_arn = var.canary_trusted_principal_arn }
      runtime_grants = { table_arn = module.control_plane.table_arn }
    }'''
    canary = b'''locals {
      canary_count = 1
      canary_max_session_duration = 3600
      canary_tags = { ReleaseId = var.canary.release_id }
      canary_principal_trust = { operator = jsonencode({ Version = "2012-10-17", Statement = [{
        Effect = "Allow", Principal = { AWS = var.canary.trusted_principal_arn }, Action = "sts:AssumeRole",
        Condition = { StringEquals = { "sts:RoleSessionName" = "promotion-fence-${var.canary.release_id}" } }
      }] }) }
    }'''
    outputs_path = "infra/opentofu/modules/control-plane/outputs.tf"
    sources = {"infra/opentofu/env/prod/main.tf": root, "infra/opentofu/modules/runtime-iam/canary.tf": canary,
               outputs_path: b'output "table_arn" {\n  value = aws_dynamodb_table.control_plane.arn\n}\n',
               "infra/opentofu/modules/control-plane/main.tf": b'resource "aws_dynamodb_table" "control_plane" {\n  name = var.table_name\n}\n',
               "infra/opentofu/modules/runtime-iam/promotion.tf": b'resource "aws_iam_role" "promotion_fence_operator" {\n  count = local.canary_count\n\n  name                 = "${var.name_prefix}-promotion-fence-operator"\n  assume_role_policy   = local.canary_principal_trust["operator"]\n  max_session_duration = local.canary_max_session_duration\n  tags                 = local.canary_tags\n}\n\nresource "aws_iam_role_policy" "promotion_fence_operator" {\n  count = local.canary_count\n\n  name = "${var.name_prefix}-promotion-fence-operator-gate"\n  role = aws_iam_role.promotion_fence_operator[0].id\n  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:GetItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = {\n            "dynamodb:LeadingKeys" = ["ENV#prod#FENCE", "ENV#prod#SEMAPHORE"]\n          }\n          Null = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:UpdateItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["ENV#prod#FENCE"] }\n          Null                        = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:ConditionCheckItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["ENV#prod#SEMAPHORE"] }\n          Null                        = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n    ]\n  })\n}\n'}
    machine = f"arn:aws:states:us-east-2:{account}:stateMachine:cnesdata-prod"
    if probe:
        # Exact #500 integrated source bytes; synthetic plan/state/readbacks.
        root = root.replace(b'  runtime_grants =', ('  state_machine_arn = "' + machine + '"\n  runtime_grants =').encode())
        sources["infra/opentofu/env/prod/main.tf"] = root
        sources["infra/opentofu/modules/runtime-iam/promotion.tf"] = b'resource "aws_iam_role" "promotion_fence_operator" {\n  count = local.canary_count\n\n  name                 = "${var.name_prefix}-promotion-fence-operator"\n  assume_role_policy   = local.canary_principal_trust["operator"]\n  max_session_duration = local.canary_max_session_duration\n  tags                 = local.canary_tags\n}\n\nresource "aws_iam_role_policy" "promotion_fence_operator" {\n  count = local.canary_count\n\n  name = "${var.name_prefix}-promotion-fence-operator-gate"\n  role = aws_iam_role.promotion_fence_operator[0].id\n  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:GetItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = {\n            "dynamodb:LeadingKeys" = ["ENV#prod#FENCE", "ENV#prod#SEMAPHORE"]\n          }\n          Null = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:UpdateItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["ENV#prod#FENCE"] }\n          Null                        = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n      {\n        Effect   = "Allow"\n        Action   = "dynamodb:ConditionCheckItem"\n        Resource = var.runtime_grants.table_arn\n        Condition = {\n          "ForAllValues:StringEquals" = { "dynamodb:LeadingKeys" = ["ENV#prod#SEMAPHORE"] }\n          Null                        = { "dynamodb:LeadingKeys" = "false" }\n        }\n      },\n      {\n        Effect   = "Allow"\n        Action   = "states:DescribeExecution"\n        Resource = "${replace(var.state_machine_arn, ":stateMachine:", ":execution:")}:*"\n      },\n    ]\n  })\n}\n'
        assert c.sha(sources["infra/opentofu/modules/runtime-iam/promotion.tf"]) == "2c1122e6ffebc349a56d3aabf5d16f3d0935d4a86b31b901f36027eebe1d5c05"
    def expression(raw):
        node = parse(raw, Budget())
        required, allowed = reference_sets(node)
        return {"references": sorted(allowed)} if required else {"constant_value": Evaluator(lambda *_: None, Budget()).value(node)}
    call = {"source": "../../modules/runtime-iam", "expressions": {}, "module": {"resources": [], "outputs": {}}}
    control = {"source": "../../modules/control-plane", "expressions": {}, "module": {"resources": [], "outputs": {}}}
    for kind, name, body in source_blocks(root):
        target = call if name == "runtime_iam" else control
        for field, raw in attributes(body).items():
            if field != "source": target["expressions"][field] = expression(raw)
    for kind, name, body in source_blocks(sources[outputs_path]):
        control["module"]["outputs"][name] = {"expression": expression(attributes(body)["value"])}
    for kind, name, body in source_blocks(sources["infra/opentofu/modules/control-plane/main.tf"]):
        control["module"]["resources"].append({"address": name, "expressions": {
            key: expression(value) for key, value in attributes(body).items()}})
    for kind, name, body in source_blocks(sources["infra/opentofu/modules/runtime-iam/promotion.tf"]):
        fields = attributes(body)
        call["module"]["resources"].append({"address": name, "count_expression": expression(fields["count"]),
            "expressions": {key: expression(value) for key, value in fields.items() if key != "count"}})
    inputs = {"canary_release_id": "r1", "canary_trusted_principal_arn": principal, "canary_storage_enabled": True,
              "shared_outputs": {"account_id": account}}
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": principal},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:RoleSessionName": "promotion-fence-r1"}}}]}
    statements = []
    for action, keys in (("GetItem", ["ENV#prod#FENCE", "ENV#prod#SEMAPHORE"]), ("UpdateItem", ["ENV#prod#FENCE"]), ("ConditionCheckItem", ["ENV#prod#SEMAPHORE"])):
        statements.append({"Effect": "Allow", "Action": "dynamodb:" + action, "Resource": table,
            "Condition": {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": keys}, "Null": {"dynamodb:LeadingKeys": "false"}}})
    if probe:
        statements.append({"Effect": "Allow", "Action": "states:DescribeExecution", "Resource": machine.replace(":stateMachine:", ":execution:") + ":*"})
    policy = {"Version": "2012-10-17", "Statement": statements}
    name = "cnesdata-prod-promotion-fence-operator"
    role = {"name": name, "arn": f"arn:aws:iam::{account}:role/{name}", "id": name, "unique_id": "AROAORIGINAL",
            "assume_role_policy": c.canonical(trust).decode(), "max_session_duration": 3600, "tags": {"ReleaseId": "r1"},
            "tags_all": {"ReleaseId": "r1", **FENCE_PROVIDER_DEFAULT_TAGS}}
    inline = {"name": name + "-gate", "role": name, "policy": c.canonical(policy).decode()}
    resources = {role_address: role, policy_address: inline,
                 table_address: {"arn": table, "name": "cnesdata-prod-control-plane"}}
    plan = {"variables": {key: {"value": value} for key, value in inputs.items()},
            "configuration": {"root_module": {"module_calls": {"runtime_iam": call, "control_plane": control}, "resources": []}},
            "resource_changes": [{"address": address, "mode": "managed", "type": address.split(".")[2],
                "change": {"actions": ["no-op"], "before": value, "after": value, "after_unknown": {}}} for address, value in resources.items()]}
    state = symbolic_state(resources) | {"version": 4, "lineage": "original-lineage", "serial": 2}
    old_readbacks = [{"service": "iam", "operation": "get_role", "observed": {"Role": {
        "RoleName": name, "Arn": role["arn"], "RoleId": role["unique_id"], "AssumeRolePolicyDocument": trust,
        "MaxSessionDuration": 3600, "Tags": [{"Key": "ReleaseId", "Value": "r1"}]
        + [{"Key": key, "Value": value} for key, value in FENCE_PROVIDER_DEFAULT_TAGS.items()]}}},
        {"service": "iam", "operation": "get_role_policy", "observed": {"RoleName": name, "PolicyName": name + "-gate", "PolicyDocument": policy}}]
    for row in old_readbacks: row["sha256"] = c.sha(c.canonical(row["observed"]))
    return plan, inputs, state, sources, old_readbacks

# Correction 6906038586 item 3: frozen product close-drain call vector, not live acceptance.
# Source VINIClUS/CnesData@2c66f62c tests/production/delivery/close_drain_call_vector.json,
# sha256 44d0cf91a69cd21ff91347887313026402ca19a483391946b046deefe93c4b63 (bytes == contract.canonical).
CLOSE_DRAIN_CALL_VECTOR = {'calls': [{'operation': 'describe_execution',
            'parameters': {'executionArn': '<state-machine-execution>:<dispatch_id>',
                           'includedData': 'METADATA_ONLY'},
            'role': 'fence_operator',
            'service': 'stepfunctions'},
           {'operation': 'get_item',
            'parameters': {'ConsistentRead': True,
                           'Key': {'pk': {'S': 'ENV#prod#FENCE'}, 'sk': {'S': 'FENCE'}},
                           'TableName': 'cnesdata-prod-control-plane'},
            'role': 'fence_operator',
            'service': 'dynamodb'},
           {'operation': 'get_item',
            'parameters': {'ConsistentRead': True,
                           'Key': {'pk': {'S': 'ENV#prod#SEMAPHORE'}, 'sk': {'S': 'UNIT'}},
                           'TableName': 'cnesdata-prod-control-plane'},
            'role': 'fence_operator',
            'service': 'dynamodb'},
           {'operation': 'transact_write_items',
            'parameters': {'TransactItems': ['<close_transaction.update>', '<close_transaction.condition_check>']},
            'role': 'fence_operator',
            'service': 'dynamodb'},
           {'operation': 'update_item',
            'parameters': {'ConditionExpression': '#version = :version AND #state = :closed AND '
                                                  'attribute_not_exists(#confirmed)',
                           'ExpressionAttributeNames': {'#confirmed': 'confirmed_at',
                                                        '#state': 'state',
                                                        '#version': 'version'},
                           'ExpressionAttributeValues': [':closed', ':confirmed', ':version'],
                           'Key': {'pk': {'S': 'ENV#prod#FENCE'}, 'sk': {'S': 'FENCE'}},
                           'TableName': 'cnesdata-prod-control-plane',
                           'UpdateExpression': 'SET #confirmed = :confirmed'},
            'role': 'fence_operator',
            'service': 'dynamodb'}],
 'close_transaction': {'condition_check': [{'ConditionCheck': {'ConditionExpression': '<AND over sorted semaphore '
                                                                                      'attributes: #vN = :vN | '
                                                                                      'attribute_not_exists(#vN)>',
                                                               'ExpressionAttributeNames': '<AND over sorted '
                                                                                           'semaphore attributes: '
                                                                                           '#vN = :vN | '
                                                                                           'attribute_not_exists(#vN)>',
                                                               'ExpressionAttributeValues': '<AND over sorted '
                                                                                            'semaphore attributes: '
                                                                                            '#vN = :vN | '
                                                                                            'attribute_not_exists(#vN)>',
                                                               'Key': {'pk': {'S': 'ENV#prod#SEMAPHORE'},
                                                                       'sk': {'S': 'UNIT'}},
                                                               'TableName': 'cnesdata-prod-control-plane'}},
                                           {'ConditionCheck': {'ConditionExpression': 'attribute_not_exists(pk)',
                                                               'Key': {'pk': {'S': 'ENV#prod#SEMAPHORE'},
                                                                       'sk': {'S': 'UNIT'}},
                                                               'TableName': 'cnesdata-prod-control-plane'}}],
                       'update': [{'Update': {'ConditionExpression': '#version = :expected AND #state = :open',
                                              'ExpressionAttributeNames': {'#changed': 'changed_at',
                                                                           '#entity': 'entity',
                                                                           '#promotion': 'promotion_id',
                                                                           '#state': 'state',
                                                                           '#version': 'version'},
                                              'ExpressionAttributeValues': [':changed',
                                                                            ':entity',
                                                                            ':expected',
                                                                            ':membership',
                                                                            ':membership_sha',
                                                                            ':open',
                                                                            ':promotion',
                                                                            ':receipt',
                                                                            ':state',
                                                                            ':version'],
                                              'Key': {'pk': {'S': 'ENV#prod#FENCE'}, 'sk': {'S': 'FENCE'}},
                                              'TableName': 'cnesdata-prod-control-plane',
                                              'UpdateExpression': 'SET #entity = :entity, #state = :state, '
                                                                  '#promotion = :promotion, #version = :version, '
                                                                  '#changed = :changed, closed_membership = '
                                                                  ':membership, closed_membership_sha256 = '
                                                                  ':membership_sha, close_receipt = :receipt REMOVE '
                                                                  'confirmed_at'}},
                                  {'Update': {'ConditionExpression': 'attribute_not_exists(pk)',
                                              'ExpressionAttributeNames': {'#changed': 'changed_at',
                                                                           '#entity': 'entity',
                                                                           '#promotion': 'promotion_id',
                                                                           '#state': 'state',
                                                                           '#version': 'version'},
                                              'ExpressionAttributeValues': [':changed',
                                                                            ':entity',
                                                                            ':membership',
                                                                            ':membership_sha',
                                                                            ':promotion',
                                                                            ':receipt',
                                                                            ':state',
                                                                            ':version'],
                                              'Key': {'pk': {'S': 'ENV#prod#FENCE'}, 'sk': {'S': 'FENCE'}},
                                              'TableName': 'cnesdata-prod-control-plane',
                                              'UpdateExpression': 'SET #entity = :entity, #state = :state, '
                                                                  '#promotion = :promotion, #version = :version, '
                                                                  '#changed = :changed, closed_membership = '
                                                                  ':membership, closed_membership_sha256 = '
                                                                  ':membership_sha, close_receipt = :receipt REMOVE '
                                                                  'confirmed_at'}}]},
 'execution_arn': 'arn:aws:states:us-east-2:<account from '
                  'activation.revisions>:execution:cnesdata-prod:<dispatch_id>',
 'role': 'fence_operator',
 'source': 'VINIClUS/CnesData#473 C-2 close-drain',
 'version': 1}


# #498 static session names, evaluated by `tofu console` (OpenTofu 1.13.9, no provider) over the `locals`
# block of cnesdata_delivery_sources/infra/opentofu/modules/runtime-iam/static-promotion.tf (sha256 below)
# with this SYNTHETIC binding. A re-pin of that file must re-evaluate these literals.
STATIC_PROMOTION_SOURCE_SHA256 = "4cfc61fa334dc5cba07be29b6a7f5404cb5ae401c3f6445e80b3d7e5517866f5"
STATIC_SESSION_VECTOR = {'binding': {'generation': 2,
             'product_source_sha': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
             'release_id': 'r0123456789abcdef0123456789abcde',
             'run_attempt': 1,
             'run_id': 42448000000,
             'shared_source_sha': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
             'static_plan_sha256': 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'},
 'sessions': {'normal': ['sp-publish-0a0f9470dbc330f1bf846639cc0cc9628999eba9',
                         'sp-retire-eec56df6d685c3eb3282e411a3ff8036e2799e9c'],
              'observer': ['sp-i-8f954d899944c0933e7704e715b134b94cea3bbe'],
              'recovery': ['sp-abort-6c76f3e9809846bdba336bcdb888f597a2b29969',
                           'sp-readback-362b1debfb4c4b1375b9ab48b147e5d312145be1',
                           'sp-rollback-fbde760d26305b75ebccba6ac13d9f80cb7f7380']}}
# #498 locals.static_policies.normal for the smallest per-reference plan the variable validation admits
# (candidate_keys ["assets/a"], rollback_versions [], retire_versions [{"key": "assets/a", "version_id": <one char of
# STATIC_VERSION_CHARS, in order>}] * n, distribution id "A", enabled_until 2027-02-12T00:00:00Z, SYNTHETIC account
# 111122223333, bucket from the pinned name_prefix), rendered by `tofu console` (OpenTofu 1.13.9, no provider) over
# the same locals block as STATIC_SESSION_VECTOR: sha256 and length of the jsonencode text, never the bytes.
STATIC_VERSION_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+/=-"
STATIC_MINIMAL_NORMAL_POLICY = {
    0: {"sha256": "887e1f7bd9e4a0a138488e8769015712f229d3b565a0708c7b43a8f53fcf2a13", "length": 616},
    1: {"sha256": "d7a1e18673630ff918e667469681a59912869a76ae1b83835856bf5afe868ad0", "length": 837},
    2: {"sha256": "c7bc45c4096ce9bb7e49491bc02657c046b960e399cde301973cb4c375ca8ae3", "length": 1058},
    43: {"sha256": "24fd592ac7e710a50feb546c5c1628bab69b0b09e523fd1b34e99ad9dcdbcd90", "length": 10119},
    44: {"sha256": "b159a490a0876270d8b82bd0d6ce3610fd90d9a8a18ad9a26bc6cb15109e5201", "length": 10340},
}
# SYNTHETIC static_promotion plan of STATIC_SESSION_VECTOR and its #498 normal/observer policies, rendered by the same
# `tofu console` run (distribution arn:aws:cloudfront::111122223333:distribution/E2SYNTHETIC0): sha256 and length only.
STATIC_PROMOTION_VECTOR = {
    "candidate_keys": ["assets/app.js", "index.html", "theme-init.js"],
    "rollback_versions": [{"key": "index.html", "version_id": "Prev.Index_1"},
                          {"key": "theme-init.js", "version_id": "Prev+Theme=2"}],
    "retire_versions": [{"key": "assets/old.js", "version_id": "Old~Version/3"},
                        {"key": "assets/old.js", "version_id": "Older-4"}],
    "multipart_keys": [], "enabled_until": "2027-02-12T00:00:00Z",
    "distribution_arn": "arn:aws:cloudfront::111122223333:distribution/E2SYNTHETIC0",
}
STATIC_POLICY_VECTOR = {
    "normal": {"sha256": "490ed9a4d05bbcae5f4a7c31d8b988e85d0d87350743506bf5ad28096ba750ce", "length": 1317},
    "observer": {"sha256": "664c77372a95ab57f33b0bc8325682b0c85bcf5603b83b953edec828ace050b3", "length": 568},
}
