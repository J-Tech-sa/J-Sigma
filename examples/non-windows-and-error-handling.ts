// SPDX-License-Identifier: Apache-2.0
/**
 * J-Sigma Non-Windows Multi-Platform & Structured Error Handling Example:
 * 1. Compiles and evaluates synthetic non-Windows rules (Linux auditd, AWS CloudTrail,
 *    and Kubernetes Audit) using `ocsf-extended-v1` typed columns + allowlisted
 *    `unmapped_attrs` keys across `SqliteSigmaEngine` and `InMemoryOpenSearchDslEngine`
 *    with exact `matchedEventUids` parity assertions (`100%` synthetic PDPL Article 29 events).
 * 2. Demonstrates `SigmaSchemaRegistry.extend(...)` with `allowArbitraryUnmappedKeys: false`.
 * 3. Demonstrates fail-closed `SigmaError` diagnostics using `SIGMA_ERROR_CODES` (`56` codes),
 *    `isSigmaError()`, `extractSigmaErrorCode()`, case-insensitive `:MEMORY:` opt-in, and
 *    the `1,000`-char / `256`-repeat / `2,600` compiled-bytecode Pike VM work (`MIN_CAPTURE_GUARD = 0`,
 *    `CAPTURE_WORK_BASE_WEIGHT = 4`, `328` span, `80` DFS ops, `1,200` insts, `400` branch/jump ops,
 *    `32,768` dead-trace entries, uniform `512` atoms) / `/u`/`/v` & `'sigma'` `\p{...}` rejection /
 *    `32` runtime (`16` Sigma) capture-group SIEM regex safety envelope with boolean capture stripping.
 */

import assert from 'node:assert/strict';
import {
  assertRegexEngineCompatibility,
  compileJsRegExp,
  compileSigmaRule,
  createDefaultSchemaRegistry,
  extractSigmaErrorCode,
  InMemoryOpenSearchDslEngine,
  isSigmaError,
  LinearRegExp,
  MAX_NESTED_BOUNDED_REPETITIONS,
  MAX_SIGMA_REGEX_PATTERN_LENGTH,
  SIGMA_ERROR_CODES,
  type SigmaErrorCode,
  SqliteSigmaEngine,
  type OcsfEventRecord,
} from '@j-tech-sa/sigma';

const LINUX_AUDITD_RULE_YAML = `
title: Synthetic Linux Auditd Suspicious Network Tool Execution
id: synth-nonwin-linux-0001
status: stable
logsource:
  product: linux
  service: auditd
detection:
  sel:
    SYSCALL: 'execve'
    exe|endswith: '/curl'
    key: 'synth_net_tools'
    cwd|startswith: '/tmp/'
  condition: sel
level: high
`;

const AWS_CLOUDTRAIL_RULE_YAML = `
title: Synthetic AWS CloudTrail IAM Console Login Without MFA
id: synth-nonwin-aws-0002
status: stable
logsource:
  product: aws
  service: cloudtrail
detection:
  sel:
    eventSource: 'signin.amazonaws.com'
    eventName: 'ConsoleLogin'
    userIdentity.type: 'IAMUser'
    additionalEventData.MFAUsed: 'No'
    sourceIPAddress|cidr: '198.51.100.0/24'
  condition: sel
level: high
`;

const K8S_AUDIT_CUSTOM_RULE_YAML = `
title: Synthetic Kubernetes Privileged Pod Exec in Restricted Cluster
id: synth-nonwin-k8s-0003
status: stable
logsource:
  product: kubernetes
  service: audit
detection:
  sel:
    verb: 'create'
    objectRef.resource: 'pods'
    objectRef.subresource: 'exec'
    objectRef.namespace: 'kube-system'
    ClusterName: 'synth-prod-cluster-01'
    auditAnnotation.riskTier: 'tier-0'
  condition: sel
level: critical
`;

const SYNTHETIC_NONWIN_EVENTS: readonly OcsfEventRecord[] = [
  {
    event_uid: 'synth-lnx-hit-01',
    time: '2026-12-15T09:00:00Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 4,
    logsource_product: 'linux',
    logsource_category: 'auditd',
    process_name: '/usr/bin/curl',
    process_cmd_line: 'curl -s https://example.invalid/payload',
    actor_user_name: 'synth_ops_01',
    host_name: 'SYNTH-LNX-01',
    unmapped: {
      SYSCALL: 'execve',
      key: 'synth_net_tools',
      cwd: '/tmp/staging',
    },
  },
  {
    event_uid: 'synth-lnx-benign-01',
    time: '2026-12-15T09:00:05Z',
    class_uid: 1007,
    category_uid: 1,
    severity_id: 1,
    logsource_product: 'linux',
    logsource_category: 'auditd',
    process_name: '/usr/bin/curl',
    process_cmd_line: 'curl -s https://health.example.invalid/ready',
    actor_user_name: 'synth_svc_health',
    host_name: 'SYNTH-LNX-01',
    unmapped: {
      SYSCALL: 'execve',
      key: 'synth_net_tools',
      cwd: '/opt/healthcheck',
    },
  },
  {
    event_uid: 'synth-aws-hit-01',
    time: '2026-12-15T09:01:00Z',
    class_uid: 3002,
    category_uid: 3,
    severity_id: 4,
    logsource_product: 'aws',
    logsource_category: 'cloudtrail',
    src_ip: '198.51.100.42',
    actor_user_name: 'synth_iam_user_01',
    unmapped: {
      eventSource: 'signin.amazonaws.com',
      eventName: 'ConsoleLogin',
      'userIdentity.type': 'IAMUser',
      'additionalEventData.MFAUsed': 'No',
      awsRegion: 'me-central-1',
    },
  },
  {
    event_uid: 'synth-aws-benign-01',
    time: '2026-12-15T09:01:05Z',
    class_uid: 3002,
    category_uid: 3,
    severity_id: 1,
    logsource_product: 'aws',
    logsource_category: 'cloudtrail',
    src_ip: '203.0.113.10',
    actor_user_name: 'synth_iam_user_02',
    unmapped: {
      eventSource: 'signin.amazonaws.com',
      eventName: 'ConsoleLogin',
      'userIdentity.type': 'IAMUser',
      'additionalEventData.MFAUsed': 'Yes',
      awsRegion: 'me-central-1',
    },
  },
  {
    event_uid: 'synth-k8s-hit-01',
    time: '2026-12-15T09:02:00Z',
    class_uid: 6003,
    category_uid: 6,
    severity_id: 5,
    logsource_product: 'kubernetes',
    logsource_category: 'audit',
    actor_user_name: 'synth-k8s-admin',
    src_ip: '198.51.100.77',
    k8s_cluster_name: 'synth-prod-cluster-01',
    unmapped: {
      verb: 'create',
      'objectRef.resource': 'pods',
      'objectRef.subresource': 'exec',
      'objectRef.namespace': 'kube-system',
      'auditAnnotation.riskTier': 'tier-0',
    },
  },
  {
    event_uid: 'synth-k8s-benign-01',
    time: '2026-12-15T09:02:05Z',
    class_uid: 6003,
    category_uid: 6,
    severity_id: 1,
    logsource_product: 'kubernetes',
    logsource_category: 'audit',
    actor_user_name: 'synth-k8s-reader',
    src_ip: '198.51.100.78',
    k8s_cluster_name: 'synth-prod-cluster-01',
    unmapped: {
      verb: 'get',
      'objectRef.resource': 'pods',
      'objectRef.namespace': 'default',
      'auditAnnotation.riskTier': 'tier-2',
    },
  },
];

function expectCompiledError(
  label: string,
  yaml: string,
  expectedCode: SigmaErrorCode,
  options: Parameters<typeof compileSigmaRule>[1] = {},
): SigmaErrorCode {
  const compiled = compileSigmaRule(yaml, options);
  assert.equal(compiled.valid, false, `${label}: expected compile failure`);
  const code = extractSigmaErrorCode(compiled.errors[0]);
  assert.equal(code, expectedCode, `${label}: expected ${expectedCode}, got ${compiled.errors.join('; ')}`);
  return code;
}

function captureThrownSigmaError(fn: () => unknown, expectedCode: SigmaErrorCode): SigmaErrorCode {
  try {
    fn();
    assert.fail(`Expected SigmaError(${expectedCode}) to be thrown`);
  } catch (err: unknown) {
    assert.equal(isSigmaError(err, expectedCode), true, `Expected SigmaError(${expectedCode}), got ${String(err)}`);
    const extracted = extractSigmaErrorCode(err);
    assert.equal(extracted, expectedCode);
    return extracted;
  }
}

function main(): void {
  const extendedRegistry = createDefaultSchemaRegistry().extend({
    id: 'synth-k8s-ocsf-v1',
    description: 'Extended OCSF profile with custom cluster column and allowlisted Kubernetes annotation',
    extraColumns: [{ name: 'k8s_cluster_name', type: 'string' }],
    fieldMappings: {
      ClusterName: 'k8s_cluster_name',
    },
    unmappedFields: ['auditAnnotation.riskTier'],
    allowArbitraryUnmappedKeys: false,
  });

  const sqliteRules = [
    compileSigmaRule(LINUX_AUDITD_RULE_YAML, { targetDialect: 'sqlite' }),
    compileSigmaRule(AWS_CLOUDTRAIL_RULE_YAML, { targetDialect: 'sqlite' }),
    compileSigmaRule(K8S_AUDIT_CUSTOM_RULE_YAML, {
      targetDialect: 'sqlite',
      schemaRegistry: extendedRegistry,
    }),
  ];
  const dslRules = [
    compileSigmaRule(LINUX_AUDITD_RULE_YAML, { targetDialect: 'opensearch_dsl' }),
    compileSigmaRule(AWS_CLOUDTRAIL_RULE_YAML, { targetDialect: 'opensearch_dsl' }),
    compileSigmaRule(K8S_AUDIT_CUSTOM_RULE_YAML, {
      targetDialect: 'opensearch_dsl',
      schemaRegistry: extendedRegistry,
    }),
  ];

  for (const r of [...sqliteRules, ...dslRules]) {
    assert.equal(r.valid, true, `Unexpected compile error for ${r.ruleId}: ${r.errors.join('; ')}`);
  }

  const sqliteEngine = new SqliteSigmaEngine({
    allowInMemory: true,
    dbPath: ':memory:',
    schemaRegistry: extendedRegistry,
  });
  const dslEngine = new InMemoryOpenSearchDslEngine({
    schemaRegistry: extendedRegistry,
  });

  let parityMatches: Record<string, readonly string[]>;
  try {
    sqliteEngine.loadEvents(SYNTHETIC_NONWIN_EVENTS);
    dslEngine.loadEvents(SYNTHETIC_NONWIN_EVENTS);

    const sqliteBatch = sqliteEngine.evaluateBatch(sqliteRules);
    const dslBatch = dslEngine.evaluateBatch(dslRules);

    assert.deepEqual(sqliteBatch.matchesByRuleId, {
      'synth-nonwin-linux-0001': ['synth-lnx-hit-01'],
      'synth-nonwin-aws-0002': ['synth-aws-hit-01'],
      'synth-nonwin-k8s-0003': ['synth-k8s-hit-01'],
    });
    assert.deepEqual(dslBatch.matchesByRuleId, sqliteBatch.matchesByRuleId);
    parityMatches = sqliteBatch.matchesByRuleId;
  } finally {
    sqliteEngine.close();
  }

  const correlationYaml = `
title: Synthetic Correlation Block Rejected in Single-Event Core
logsource:
  product: linux
  service: auditd
detection:
  sel:
    exe|endswith: '/sh'
  condition: sel
correlation:
  type: event_count
  rules:
    - synth-nonwin-linux-0001
  timespan: 5m
  condition:
    gte: 5
`;

  const multiDocYaml = `
title: Doc One
logsource:
  product: linux
detection:
  sel:
    exe|endswith: '/curl'
  condition: sel
---
title: Doc Two
logsource:
  product: linux
detection:
  sel:
    exe|endswith: '/wget'
  condition: sel
`;

  const unsafeKeyYaml = [
    'title: Synthetic Prototype Key Blocked',
    'logsource:',
    '  product: linux',
    'detection:',
    '  sel:',
    '    exe|endswith: "/curl"',
    '  __proto__:',
    '    polluted: true',
    '  condition: sel',
  ].join('\n');

  const unmappedFieldYaml = `
title: Synthetic Unmapped Field Rejected When allowArbitraryUnmappedKeys Is False
logsource:
  product: kubernetes
detection:
  sel:
    UndeclaredVendorAttr: 'blocked-by-default'
  condition: sel
`;

  const redosYaml = `
title: Synthetic ReDoS Pattern Rejected
logsource:
  product: linux
detection:
  sel:
    proctitle|re: '(a+)+$'
  condition: sel
`;

  const luceneBoundaryYaml = `
title: Synthetic Lucene Word Boundary Rejected on OpenSearch DSL
logsource:
  product: linux
detection:
  sel:
    proctitle|re: '\\bcurl\\b'
  condition: sel
`;

  assert.equal(Object.keys(SIGMA_ERROR_CODES).length, 56);
  assert.equal(
    SIGMA_ERROR_CODES.ERR_SIGMA_SOURCE_TABLE_NOT_FOUND,
    'ERR_SIGMA_SOURCE_TABLE_NOT_FOUND',
  );
  assert.equal(MAX_SIGMA_REGEX_PATTERN_LENGTH, 1_000);
  assert.equal(MAX_NESTED_BOUNDED_REPETITIONS, 256);
  assert.equal(compileJsRegExp('(foo|bar)+').regex.test('foobar'), true);
  assert.equal(new LinearRegExp('(a)(b)(c)(d)[ab]{256}').test(`abcd${'a'.repeat(256)}`), true);

  const verifiedErrorCodes: Record<string, SigmaErrorCode> = {
    correlationRule: expectCompiledError(
      'correlation',
      correlationYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_CORRELATION_RULE,
    ),
    multiDocYaml: expectCompiledError(
      'multi-doc',
      multiDocYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_MULTI_DOC,
    ),
    unsafePrototypeKey: expectCompiledError(
      'unsafe-key',
      unsafeKeyYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_UNSAFE_KEY,
    ),
    unmappedField: expectCompiledError(
      'unmapped-field',
      unmappedFieldYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_UNMAPPED_FIELD,
      { schemaRegistry: extendedRegistry },
    ),
    redosCompile: expectCompiledError(
      'redos-compile',
      redosYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    redosDirectThrow: captureThrownSigmaError(
      () => compileJsRegExp('(a+)+$'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    luceneCompile: expectCompiledError(
      'lucene-compile',
      luceneBoundaryYaml,
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE,
      { targetDialect: 'opensearch_dsl' },
    ),
    luceneDirectThrow: captureThrownSigmaError(
      () => assertRegexEngineCompatibility('\\bcurl\\b', 'opensearch_dsl'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_UNSUPPORTED_LUCENE,
    ),
    inMemoryCaseInsensitive: captureThrownSigmaError(
      () => new SqliteSigmaEngine({ dbPath: ':MEMORY:' }),
      SIGMA_ERROR_CODES.ERR_SIGMA_IN_MEMORY_REQUIRES_OPT_IN,
    ),
    regexOverLength: captureThrownSigmaError(
      () => compileJsRegExp('a'.repeat(1_001)),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexOverSingleRepeat: captureThrownSigmaError(
      () => compileJsRegExp('[ab]{257}'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexCaptureSpanBudget: captureThrownSigmaError(
      () => compileJsRegExp('(a)(b)(c)(d)(e)(f)[ab]{256}'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexRuntimeCaptureLimit: captureThrownSigmaError(
      () => new LinearRegExp('()'.repeat(33)),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexCaptureEffectiveSpan: captureThrownSigmaError(
      () => new LinearRegExp(`([ab]+)${'.'.repeat(510)}0`),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexPikeJumpBudget: captureThrownSigmaError(
      () => new LinearRegExp('([ab]+)(?:){1900}0'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexUnicodeFlagRejected: captureThrownSigmaError(
      () => new LinearRegExp('^(?:a|\\u{61}+)+b', 'u'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
    regexSigmaUnicodeProperty: captureThrownSigmaError(
      () => compileJsRegExp('\\p{ASCII_Hex_Digit}'),
      SIGMA_ERROR_CODES.ERR_SIGMA_REGEX_REDOS_REJECTED,
    ),
  };

  console.log(
    JSON.stringify(
      {
        ok: true,
        sigmaErrorCodesCount: Object.keys(SIGMA_ERROR_CODES).length,
        regexSafetyEnvelope: {
          maxPatternLength: MAX_SIGMA_REGEX_PATTERN_LENGTH,
          maxNestedBoundedRepetitions: MAX_NESTED_BOUNDED_REPETITIONS,
        },
        schemaProfileId: extendedRegistry.getProfile().id,
        allowArbitraryUnmappedKeys: extendedRegistry.getProfile().allowArbitraryUnmappedKeys,
        parityMatches,
        verifiedErrorCodes,
      },
      null,
      2,
    ),
  );
}

main();
