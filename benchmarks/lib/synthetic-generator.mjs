// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic PRNG (mulberry32) and calibrated multi-OCSF synthetic benchmark corpus generator.
 *
 * All synthetic hostnames, IPs (RFC 5737 / RFC 1918), domains (.example), and usernames are
 * 100% synthetic and anonymized in compliance with Saudi PDPL Article 29.
 */

import crypto from 'node:crypto';
import { sha256Hex } from './provenance.mjs';
import { quantileSorted, roundNum } from './stats.mjs';

export const BENCH_SEED = 20261215;

export const OCSF_BENCH_FAMILIES = [
  { key: 'windows/process_creation', product: 'windows', category: 'process_creation', classUid: 1007, categoryUid: 1, eventCode: '1' },
  { key: 'windows/registry_event', product: 'windows', category: 'registry_event', classUid: 201001, categoryUid: 2, eventCode: '13' },
  { key: 'windows/network_connection', product: 'windows', category: 'network_connection', classUid: 4001, categoryUid: 4, eventCode: '3' },
  { key: 'linux/auditd', product: 'linux', category: 'auditd', classUid: 1000, categoryUid: 1, eventCode: 'SYSCALL' },
  { key: 'aws/cloudtrail', product: 'aws', category: 'cloudtrail', classUid: 1000, categoryUid: 6, eventCode: 'AwsApiCall' },
  { key: 'windows/dns_query', product: 'windows', category: 'dns_query', classUid: 4003, categoryUid: 4, eventCode: '22' },
];

const SUB_BUCKETS_PER_FAMILY = 20;
const TOTAL_STRATA = OCSF_BENCH_FAMILIES.length * SUB_BUCKETS_PER_FAMILY; // 120 (~0.833% per stratum)

export function mulberry32(seed = BENCH_SEED) {
  let state = seed >>> 0;
  return function nextRandom() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatYamlScalar(val) {
  if (typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  return JSON.stringify(String(val));
}

function buildSigmaYaml({ id, title, product, category, selections, condition, tags = [] }) {
  const lines = [
    `title: ${formatYamlScalar(title)}`,
    `id: ${id}`,
    'status: experimental',
    'logsource:',
    `  product: ${product}`,
    `  category: ${category}`,
    'detection:',
  ];

  for (const [selName, fields] of Object.entries(selections)) {
    lines.push(`  ${selName}:`);
    for (const [fieldKey, fieldVal] of Object.entries(fields)) {
      if (Array.isArray(fieldVal)) {
        lines.push(`    ${fieldKey}:`);
        for (const item of fieldVal) {
          lines.push(`      - ${formatYamlScalar(item)}`);
        }
      } else {
        lines.push(`    ${fieldKey}: ${formatYamlScalar(fieldVal)}`);
      }
    }
  }

  lines.push(`  condition: ${condition}`);
  if (tags.length > 0) {
    lines.push('tags:');
    for (const tag of tags) {
      lines.push(`  - ${tag}`);
    }
  }
  lines.push('level: medium');
  return `${lines.join('\n')}\n`;
}

function b64PlainForStratum(familyTag, sb) {
  // Exact 15-byte ASCII payload -> 20 clean [A-Za-z0-9] base64 chars (no =, +, /)
  return `${familyTag}AuditTag${sb}01`;
}

function buildCalibratedStratumEvent(eventIdx, stratumIdx) {
  const familyIdx = stratumIdx % OCSF_BENCH_FAMILIES.length;
  const bucket = Math.floor(stratumIdx / OCSF_BENCH_FAMILIES.length);
  const sb = pad2(bucket);
  const fam = OCSF_BENCH_FAMILIES[familyIdx];
  const uid = `cal-ev-${String(eventIdx).padStart(7, '0')}`;
  const tsMs = Date.UTC(2026, 11, 15, 0, 0, 0) + eventIdx * 100;
  const time = new Date(tsMs).toISOString();

  const base = {
    event_uid: uid,
    time,
    class_uid: fam.classUid,
    category_uid: fam.categoryUid,
    severity_id: 2,
    event_code: fam.eventCode,
    logsource_product: fam.product,
    logsource_category: fam.category,
  };

  const dashNop = bucket % 2 === 0 ? '/nop' : '-nop';
  const dashEnc = bucket % 2 === 0 ? '-enc' : '/enc';

  if (familyIdx === 0) {
    // windows/process_creation
    const b64Tok = Buffer.from(b64PlainForStratum('Wpc', sb), 'utf8').toString('base64');
    return {
      ...base,
      process_name: `C:\\Program Files\\SynthSuite\\Bin${sb}\\synthproc_${sb}.exe`,
      parent_process_name: `C:\\Windows\\System32\\svchost_wpc${sb}.exe`,
      original_file_name: `synthproc_${sb}.exe`,
      actor_user_name: `svc_wpc_${sb}`,
      host_name: `WKSTN-WPC-${sb}`,
      integrity_level: `High-${sb}`,
      process_cmd_line: `"C:\\Program Files\\SynthSuite\\Bin${sb}\\synthproc_${sb}.exe" ${dashNop} ${dashEnc} ${b64Tok} --profile=wpc-${sb}-mode --target=host${sb}.corp.example`,
      raw_message: `proc_create host=WKSTN-WPC-${sb} profile=wpc-${sb}-mode`,
    };
  }

  if (familyIdx === 1) {
    // windows/registry_event
    return {
      ...base,
      process_name: `C:\\Windows\\System32\\reg_agent_${sb}.exe`,
      reg_key: `HKLM\\Software\\Policies\\SynthOrg\\Policy_${sb}\\RunKey_${sb}`,
      reg_details: `DWORD (0x000001${sb}) --reg-action=wrg-${sb}-apply`,
      event_type: `SetValue_${sb}`,
      actor_user_name: `reg_admin_${sb}`,
      host_name: `WKSTN-WRG-${sb}`,
      raw_message: `registry_set key=Policy_${sb} action=wrg-${sb}-apply`,
    };
  }

  if (familyIdx === 2) {
    // windows/network_connection
    const dstIp = `198.51.100.${bucket * 8 + 4}`;
    const srcIp = `10.42.${bucket}.15`;
    return {
      ...base,
      process_name: `C:\\Program Files\\NetProbe\\netprobe_${sb}.exe`,
      src_ip: srcIp,
      dst_ip: dstIp,
      dst_port: 8400 + bucket,
      protocol: bucket % 2 === 0 ? 'tcp' : 'udp',
      actor_user_name: `net_svc_${sb}`,
      host_name: `WKSTN-WNET-${sb}`,
      raw_message: `netflow src=${srcIp} dst=${dstIp} tag=wnet-${sb}-flow`,
    };
  }

  if (familyIdx === 3) {
    // linux/auditd
    return {
      ...base,
      process_name: `/usr/local/sbin/audit_worker_${sb}`,
      process_cmd_line: `/usr/local/sbin/audit_worker_${sb} --audit-bucket=lnx-${sb} --flag=exec-${sb}`,
      actor_user_name: `audit_op_${sb}`,
      host_name: `lnx-node-${sb}.internal.example`,
      unmapped: {
        SYSCALL: `execve_${sb}`,
        key: `audit_rule_${sb}`,
        cwd: `/var/opt/synth_${sb}`,
      },
      raw_message: `type=SYSCALL syscall=execve_${sb} key=audit_rule_${sb}`,
    };
  }

  if (familyIdx === 4) {
    // aws/cloudtrail
    const srcIp = `203.0.113.${bucket * 8 + 5}`;
    return {
      ...base,
      src_ip: srcIp,
      actor_user_name: `cloud_role_${sb}`,
      host_name: `aws-ct-collector-${sb}`,
      unmapped: {
        eventSource: `synthsvc${sb}.amazonaws.com`,
        eventName: `ModifySynthPolicy_${sb}`,
        awsRegion: `me-central-${(bucket % 3) + 1}`,
        userAgent: `synth-sdk/2.${sb}.0`,
      },
      raw_message: `cloudtrail source=synthsvc${sb}.amazonaws.com event=ModifySynthPolicy_${sb}`,
    };
  }

  // windows/dns_query
  return {
    ...base,
    process_name: `C:\\Program Files\\DnsAgent\\dnsclient_${sb}.exe`,
    dns_query: `beacon-${sb}.zone${sb}.telemetry.example`,
    query_results: `type:A;192.0.2.${bucket * 8 + 2};status:NOERROR`,
    host_name: `WKSTN-DNS-${sb}`,
    actor_user_name: `dns_svc_${sb}`,
    raw_message: `dns_query qname=beacon-${sb}.zone${sb}.telemetry.example`,
  };
}

function buildRuleForFamily(familyIdx, bucket, round, ruleIdx) {
  const fam = OCSF_BENCH_FAMILIES[familyIdx];
  const sb = pad2(bucket);
  const id = `jsigma-cal-${String(ruleIdx).padStart(4, '0')}`;
  const isSingle = round < 8;
  const pairOffset = isSingle ? 0 : 1 + ((round - 8) % 5);
  const pairShape = isSingle ? round : Math.floor((round - 8) / 5);
  const bucket2 = (bucket + pairOffset) % SUB_BUCKETS_PER_FAMILY;
  const sb2 = pad2(bucket2);
  const targetBuckets = isSingle ? [bucket] : [bucket, bucket2];

  let selections;
  let condition = 'sel';
  let modDesc = '';

  if (familyIdx === 0) {
    // windows/process_creation
    if (isSingle) {
      switch (pairShape) {
        case 0:
          // Ensure first windows/process_creation rule showcases endswith + windash
          selections = {
            sel: {
              'Image|endswith': `\\synthproc_${sb}.exe`,
              'CommandLine|windash|contains': '-nop',
            },
          };
          modDesc = 'endswith+windash';
          break;
        case 1:
          selections = {
            sel: {
              'CommandLine|base64|contains': b64PlainForStratum('Wpc', sb),
              'ParentImage|startswith': `C:\\Windows\\System32\\svchost_wpc${sb}`,
            },
          };
          modDesc = 'base64+startswith';
          break;
        case 2:
          selections = {
            sel: {
              'CommandLine|re': `^.*--profile=wpc-${sb}-mode.*$`,
              User: `svc_wpc_${sb}`,
            },
          };
          modDesc = 're+equals';
          break;
        case 3:
          selections = {
            sel: {
              'CommandLine|contains|all': [`--profile=wpc-${sb}-mode`, `--target=host${sb}.corp.example`],
              ComputerName: `WKSTN-WPC-${sb}`,
            },
          };
          modDesc = 'contains_all+equals';
          break;
        case 4:
          selections = {
            sel: {
              OriginalFileName: `synthproc_${sb}.exe`,
              IntegrityLevel: `High-${sb}`,
            },
            filter: {
              User: 'SYSTEM',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'equals+not_filter';
          break;
        case 5:
          selections = {
            sel: {
              'Image|contains': `\\Bin${sb}\\synthproc_${sb}`,
              'CommandLine|windash|contains': '-enc',
            },
          };
          modDesc = 'contains+windash';
          break;
        case 6:
          selections = {
            sel: {
              ComputerName: `WKSTN-WPC-${sb}`,
              'CommandLine|endswith': `--target=host${sb}.corp.example`,
            },
          };
          modDesc = 'equals+endswith';
          break;
        default:
          selections = {
            sel: {
              'ParentImage|endswith': `\\svchost_wpc${sb}.exe`,
              'CommandLine|base64|contains': b64PlainForStratum('Wpc', sb),
            },
          };
          modDesc = 'endswith+base64';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { 'Image|endswith': `\\synthproc_${sb}.exe` },
            sel_b: { 'Image|endswith': `\\synthproc_${sb2}.exe` },
          };
          condition = '1 of sel_*';
          modDesc = '1of_endswith';
          break;
        case 1:
          selections = {
            sel: {
              User: [`svc_wpc_${sb}`, `svc_wpc_${sb2}`],
              'CommandLine|windash|contains': '-nop',
            },
            filter: {
              ComputerName: 'WKSTN-NONEXISTENT-99',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'list+windash+not';
          break;
        case 2:
          selections = {
            sel: {
              'CommandLine|re': `^.*--profile=wpc-(?:${sb}|${sb2})-mode.*$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              'CommandLine|base64|contains': [
                b64PlainForStratum('Wpc', sb),
                b64PlainForStratum('Wpc', sb2),
              ],
            },
          };
          modDesc = 'base64_list';
          break;
      }
    }
  } else if (familyIdx === 1) {
    // windows/registry_event
    if (isSingle) {
      switch (pairShape) {
        case 0:
          selections = {
            sel: {
              'TargetObject|startswith': `HKLM\\Software\\Policies\\SynthOrg\\Policy_${sb}\\`,
              'Details|contains': `wrg-${sb}-apply`,
            },
          };
          modDesc = 'startswith+contains';
          break;
        case 1:
          selections = {
            sel: {
              'TargetObject|endswith': `\\RunKey_${sb}`,
              EventType: `SetValue_${sb}`,
            },
          };
          modDesc = 'endswith+equals';
          break;
        case 2:
          selections = {
            sel: {
              'Details|re': `^.*--reg-action=wrg-${sb}-apply.*$`,
              'Image|endswith': `\\reg_agent_${sb}.exe`,
            },
          };
          modDesc = 're+endswith';
          break;
        case 3:
          selections = {
            sel: {
              'TargetObject|contains': `\\Policy_${sb}\\RunKey_${sb}`,
              User: `reg_admin_${sb}`,
            },
          };
          modDesc = 'contains+equals';
          break;
        case 4:
          selections = {
            sel: {
              EventType: `SetValue_${sb}`,
              'Details|endswith': `wrg-${sb}-apply`,
            },
            filter: {
              User: 'LOCAL SERVICE',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'equals+endswith+not';
          break;
        case 5:
          selections = {
            sel: {
              TargetObject: `HKLM\\Software\\Policies\\SynthOrg\\Policy_${sb}\\RunKey_${sb}`,
            },
          };
          modDesc = 'equals';
          break;
        case 6:
          selections = {
            sel: {
              'Image|startswith': 'C:\\Windows\\System32\\reg_agent_',
              'Image|endswith': `_${sb}.exe`,
            },
          };
          modDesc = 'startswith+endswith';
          break;
        default:
          selections = {
            sel: {
              'Details|contains|all': [`0x000001${sb}`, `wrg-${sb}-apply`],
            },
          };
          modDesc = 'contains_all';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { 'TargetObject|endswith': `\\RunKey_${sb}` },
            sel_b: { 'TargetObject|endswith': `\\RunKey_${sb2}` },
          };
          condition = '1 of sel_*';
          modDesc = '1of_endswith';
          break;
        case 1:
          selections = {
            sel: {
              EventType: [`SetValue_${sb}`, `SetValue_${sb2}`],
            },
            filter: {
              User: 'SYSTEM',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'list+not';
          break;
        case 2:
          selections = {
            sel: {
              'Details|re': `^.*--reg-action=wrg-(?:${sb}|${sb2})-apply.*$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              'Image|endswith': [`\\reg_agent_${sb}.exe`, `\\reg_agent_${sb2}.exe`],
            },
          };
          modDesc = 'endswith_list';
          break;
      }
    }
  } else if (familyIdx === 2) {
    // windows/network_connection
    const dstCidr = `198.51.100.${bucket * 8}/29`;
    const dstCidr2 = `198.51.100.${bucket2 * 8}/29`;
    const srcCidr = `10.42.${bucket}.0/24`;
    const srcCidr2 = `10.42.${bucket2}.0/24`;
    if (isSingle) {
      switch (pairShape) {
        case 0:
          selections = {
            sel: {
              'DestinationIp|cidr': dstCidr,
              DestinationPort: 8400 + bucket,
            },
          };
          modDesc = 'cidr+equals';
          break;
        case 1:
          selections = {
            sel: {
              'SourceIp|cidr': srcCidr,
              'Image|endswith': `\\netprobe_${sb}.exe`,
            },
          };
          modDesc = 'cidr+endswith';
          break;
        case 2:
          selections = {
            sel: {
              'Message|re': `^netflow.*tag=wnet-${sb}-flow$`,
              'DestinationIp|cidr': dstCidr,
            },
          };
          modDesc = 're+cidr';
          break;
        case 3:
          selections = {
            sel: {
              DestinationPort: 8400 + bucket,
              Protocol: bucket % 2 === 0 ? 'tcp' : 'udp',
            },
          };
          modDesc = 'port+protocol';
          break;
        case 4:
          selections = {
            sel: {
              'SourceIp|cidr': srcCidr,
              User: `net_svc_${sb}`,
            },
            filter: {
              DestinationPort: 443,
            },
          };
          condition = 'sel and not filter';
          modDesc = 'cidr+not';
          break;
        case 5:
          selections = {
            sel: {
              'Image|startswith': 'C:\\Program Files\\NetProbe\\',
              'Image|endswith': `netprobe_${sb}.exe`,
            },
          };
          modDesc = 'startswith+endswith';
          break;
        case 6:
          selections = {
            sel: {
              'Message|contains': `tag=wnet-${sb}-flow`,
              ComputerName: `WKSTN-WNET-${sb}`,
            },
          };
          modDesc = 'contains+equals';
          break;
        default:
          selections = {
            sel: {
              'DestinationIp|cidr': dstCidr,
              'SourceIp|cidr': srcCidr,
            },
          };
          modDesc = 'dual_cidr';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { 'DestinationIp|cidr': dstCidr },
            sel_b: { 'DestinationIp|cidr': dstCidr2 },
          };
          condition = '1 of sel_*';
          modDesc = '1of_cidr';
          break;
        case 1:
          selections = {
            sel: {
              'SourceIp|cidr': [srcCidr, srcCidr2],
            },
            filter: {
              DestinationPort: 80,
            },
          };
          condition = 'sel and not filter';
          modDesc = 'cidr_list+not';
          break;
        case 2:
          selections = {
            sel: {
              'Message|re': `^netflow.*tag=wnet-(?:${sb}|${sb2})-flow$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              DestinationPort: [8400 + bucket, 8400 + bucket2],
            },
          };
          modDesc = 'port_list';
          break;
      }
    }
  } else if (familyIdx === 3) {
    // linux/auditd
    if (isSingle) {
      switch (pairShape) {
        case 0:
          selections = {
            sel: {
              SYSCALL: `execve_${sb}`,
              'exe|startswith': `/usr/local/sbin/audit_worker_${sb}`,
            },
          };
          modDesc = 'equals+startswith';
          break;
        case 1:
          selections = {
            sel: {
              'proctitle|contains': `--audit-bucket=lnx-${sb}`,
              key: `audit_rule_${sb}`,
            },
          };
          modDesc = 'contains+equals';
          break;
        case 2:
          selections = {
            sel: {
              'proctitle|re': `^.*--audit-bucket=lnx-${sb}.*$`,
              'cwd|startswith': `/var/opt/synth_${sb}`,
            },
          };
          modDesc = 're+startswith';
          break;
        case 3:
          selections = {
            sel: {
              'exe|endswith': `/audit_worker_${sb}`,
              auid: `audit_op_${sb}`,
            },
          };
          modDesc = 'endswith+equals';
          break;
        case 4:
          selections = {
            sel: {
              key: `audit_rule_${sb}`,
              'proctitle|endswith': `--flag=exec-${sb}`,
            },
            filter: {
              auid: 'root',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'equals+endswith+not';
          break;
        case 5:
          selections = {
            sel: {
              cwd: `/var/opt/synth_${sb}`,
              SYSCALL: `execve_${sb}`,
            },
          };
          modDesc = 'dual_equals';
          break;
        case 6:
          selections = {
            sel: {
              'proctitle|contains|all': [`--audit-bucket=lnx-${sb}`, `--flag=exec-${sb}`],
            },
          };
          modDesc = 'contains_all';
          break;
        default:
          selections = {
            sel: {
              ComputerName: `lnx-node-${sb}.internal.example`,
              'exe|contains': `audit_worker_${sb}`,
            },
          };
          modDesc = 'equals+contains';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { SYSCALL: `execve_${sb}` },
            sel_b: { SYSCALL: `execve_${sb2}` },
          };
          condition = '1 of sel_*';
          modDesc = '1of_equals';
          break;
        case 1:
          selections = {
            sel: {
              key: [`audit_rule_${sb}`, `audit_rule_${sb2}`],
            },
            filter: {
              auid: 'nobody',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'list+not';
          break;
        case 2:
          selections = {
            sel: {
              'proctitle|re': `^.*--audit-bucket=lnx-(?:${sb}|${sb2}).*$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              'exe|endswith': [`/audit_worker_${sb}`, `/audit_worker_${sb2}`],
            },
          };
          modDesc = 'endswith_list';
          break;
      }
    }
  } else if (familyIdx === 4) {
    // aws/cloudtrail
    const srcCidr = `203.0.113.${bucket * 8}/29`;
    const srcCidr2 = `203.0.113.${bucket2 * 8}/29`;
    if (isSingle) {
      switch (pairShape) {
        case 0:
          selections = {
            sel: {
              eventSource: `synthsvc${sb}.amazonaws.com`,
              'eventName|startswith': `ModifySynthPolicy_${sb}`,
            },
          };
          modDesc = 'equals+startswith';
          break;
        case 1:
          selections = {
            sel: {
              'sourceIPAddress|cidr': srcCidr,
              'userAgent|contains': `synth-sdk/2.${sb}.0`,
            },
          };
          modDesc = 'cidr+contains';
          break;
        case 2:
          selections = {
            sel: {
              'eventName|re': `^ModifySynthPolicy_${sb}$`,
              awsRegion: `me-central-${(bucket % 3) + 1}`,
            },
          };
          modDesc = 're+equals';
          break;
        case 3:
          selections = {
            sel: {
              'eventSource|endswith': `${sb}.amazonaws.com`,
              User: `cloud_role_${sb}`,
            },
          };
          modDesc = 'endswith+equals';
          break;
        case 4:
          selections = {
            sel: {
              eventName: `ModifySynthPolicy_${sb}`,
              'sourceIPAddress|cidr': srcCidr,
            },
            filter: {
              User: 'aws_root_disabled',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'equals+cidr+not';
          break;
        case 5:
          selections = {
            sel: {
              'userAgent|startswith': `synth-sdk/2.${sb}`,
              eventSource: `synthsvc${sb}.amazonaws.com`,
            },
          };
          modDesc = 'startswith+equals';
          break;
        case 6:
          selections = {
            sel: {
              'eventName|contains': `SynthPolicy_${sb}`,
              'userAgent|endswith': `.${sb}.0`,
            },
          };
          modDesc = 'contains+endswith';
          break;
        default:
          selections = {
            sel: {
              User: `cloud_role_${sb}`,
              awsRegion: `me-central-${(bucket % 3) + 1}`,
            },
          };
          modDesc = 'dual_equals';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { eventSource: `synthsvc${sb}.amazonaws.com` },
            sel_b: { eventSource: `synthsvc${sb2}.amazonaws.com` },
          };
          condition = '1 of sel_*';
          modDesc = '1of_equals';
          break;
        case 1:
          selections = {
            sel: {
              'sourceIPAddress|cidr': [srcCidr, srcCidr2],
            },
            filter: {
              User: 'aws_service_bot',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'cidr_list+not';
          break;
        case 2:
          selections = {
            sel: {
              'eventName|re': `^ModifySynthPolicy_(?:${sb}|${sb2})$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              'userAgent|contains': [`synth-sdk/2.${sb}.0`, `synth-sdk/2.${sb2}.0`],
            },
          };
          modDesc = 'contains_list';
          break;
      }
    }
  } else {
    // windows/dns_query
    if (isSingle) {
      switch (pairShape) {
        case 0:
          selections = {
            sel: {
              'QueryName|endswith': `.zone${sb}.telemetry.example`,
              'QueryResults|contains': `192.0.2.${bucket * 8 + 2}`,
            },
          };
          modDesc = 'endswith+contains';
          break;
        case 1:
          selections = {
            sel: {
              'QueryName|startswith': `beacon-${sb}.`,
              'Image|endswith': `\\dnsclient_${sb}.exe`,
            },
          };
          modDesc = 'startswith+endswith';
          break;
        case 2:
          selections = {
            sel: {
              'QueryName|re': `^beacon-${sb}\\.zone${sb}\\.telemetry\\.example$`,
            },
          };
          modDesc = 're';
          break;
        case 3:
          selections = {
            sel: {
              QueryName: `beacon-${sb}.zone${sb}.telemetry.example`,
              ComputerName: `WKSTN-DNS-${sb}`,
            },
          };
          modDesc = 'dual_equals';
          break;
        case 4:
          selections = {
            sel: {
              'QueryResults|contains': `192.0.2.${bucket * 8 + 2};`,
              User: `dns_svc_${sb}`,
            },
            filter: {
              'QueryName|endswith': '.invalid',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'contains+not';
          break;
        case 5:
          selections = {
            sel: {
              'QueryName|contains': `beacon-${sb}.zone${sb}`,
              'Image|contains': `dnsclient_${sb}`,
            },
          };
          modDesc = 'dual_contains';
          break;
        case 6:
          selections = {
            sel: {
              'QueryResults|startswith': `type:A;192.0.2.${bucket * 8 + 2}`,
              'QueryResults|endswith': ';status:NOERROR',
            },
          };
          modDesc = 'startswith+endswith';
          break;
        default:
          selections = {
            sel: {
              Image: `C:\\Program Files\\DnsAgent\\dnsclient_${sb}.exe`,
            },
          };
          modDesc = 'equals';
          break;
      }
    } else {
      switch (pairShape) {
        case 0:
          selections = {
            sel_a: { 'QueryName|endswith': `.zone${sb}.telemetry.example` },
            sel_b: { 'QueryName|endswith': `.zone${sb2}.telemetry.example` },
          };
          condition = '1 of sel_*';
          modDesc = '1of_endswith';
          break;
        case 1:
          selections = {
            sel: {
              'QueryName|startswith': [`beacon-${sb}.`, `beacon-${sb2}.`],
            },
            filter: {
              ComputerName: 'WKSTN-UNUSED-99',
            },
          };
          condition = 'sel and not filter';
          modDesc = 'startswith_list+not';
          break;
        case 2:
          selections = {
            sel: {
              'QueryName|re': `^beacon-(?:${sb}|${sb2})\\.zone(?:${sb}|${sb2})\\.telemetry\\.example$`,
            },
          };
          modDesc = 're_alt';
          break;
        default:
          selections = {
            sel: {
              'QueryResults|contains': [
                `192.0.2.${bucket * 8 + 2}`,
                `192.0.2.${bucket2 * 8 + 2}`,
              ],
            },
          };
          modDesc = 'contains_list';
          break;
      }
    }
  }

  const title = `Calibrated ${fam.key} [${modDesc}] b${sb}${isSingle ? '' : `+b${sb2}`} #${ruleIdx}`;
  const yaml = buildSigmaYaml({
    id,
    title,
    product: fam.product,
    category: fam.category,
    selections,
    condition,
    tags: ['attack.execution', `j_sigma.family_${fam.product}_${fam.category}`],
  });

  return {
    ruleId: id,
    title,
    family: fam.key,
    buckets: targetBuckets,
    yaml,
  };
}

export function generateCalibratedRuleSet(ruleCount, { seed = BENCH_SEED } = {}) {
  if (!Number.isInteger(ruleCount) || ruleCount < 1 || ruleCount > 3360) {
    throw new Error(`ERR_BENCH_GENERATOR: ruleCount must be an integer in [1, 3360], got ${String(ruleCount)}`);
  }
  const rng = mulberry32(seed ^ 0x9e3779b9);
  const bucketOffsets = OCSF_BENCH_FAMILIES.map(() => Math.floor(rng() * SUB_BUCKETS_PER_FAMILY));

  const rules = [];
  for (let i = 0; i < ruleCount; i += 1) {
    const familyIdx = i % OCSF_BENCH_FAMILIES.length;
    const localIdx = Math.floor(i / OCSF_BENCH_FAMILIES.length);
    const bucket = (localIdx + bucketOffsets[familyIdx]) % SUB_BUCKETS_PER_FAMILY;
    const round = Math.floor(localIdx / SUB_BUCKETS_PER_FAMILY);
    rules.push(buildRuleForFamily(familyIdx, bucket, round, i));
  }
  return rules;
}

function buildCalibratedStrataOrder(eventCount, seed = BENCH_SEED) {
  const rng = mulberry32(seed);
  const strata = new Uint8Array(eventCount);
  for (let i = 0; i < eventCount; i += 1) {
    strata[i] = i % TOTAL_STRATA;
  }
  for (let i = eventCount - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = strata[i];
    strata[i] = strata[j];
    strata[j] = tmp;
  }
  return strata;
}

export function generateCalibratedEvents(eventCount, { seed = BENCH_SEED } = {}) {
  if (!Number.isInteger(eventCount) || eventCount < 1) {
    throw new Error(`ERR_BENCH_GENERATOR: eventCount must be a positive integer, got ${String(eventCount)}`);
  }
  const strata = buildCalibratedStrataOrder(eventCount, seed);
  const events = new Array(eventCount);
  for (let i = 0; i < eventCount; i += 1) {
    events[i] = buildCalibratedStratumEvent(i, strata[i]);
  }
  return events;
}

export function streamCalibratedEventsInBatches(
  eventCount,
  batchSize,
  onBatch,
  { seed = BENCH_SEED } = {},
) {
  if (!Number.isInteger(eventCount) || eventCount < 1) {
    throw new Error(`ERR_BENCH_GENERATOR: eventCount must be a positive integer, got ${String(eventCount)}`);
  }
  const strata = buildCalibratedStrataOrder(eventCount, seed);
  const hasher = crypto.createHash('sha256');
  const size = Math.max(64, Math.trunc(batchSize));
  for (let start = 0; start < eventCount; start += size) {
    const end = Math.min(eventCount, start + size);
    const batch = new Array(end - start);
    let chunkStr = '';
    for (let i = start; i < end; i += 1) {
      const ev = buildCalibratedStratumEvent(i, strata[i]);
      batch[i - start] = ev;
      chunkStr += (i === 0 ? '' : '\n') + JSON.stringify(ev);
    }
    hasher.update(chunkStr);
    onBatch(batch, start, end);
  }
  return hasher.digest('hex');
}

export async function streamCalibratedEventsInBatchesAsync(
  eventCount,
  batchSize,
  onBatch,
  { seed = BENCH_SEED } = {},
) {
  if (!Number.isInteger(eventCount) || eventCount < 1) {
    throw new Error(`ERR_BENCH_GENERATOR: eventCount must be a positive integer, got ${String(eventCount)}`);
  }
  const strata = buildCalibratedStrataOrder(eventCount, seed);
  const hasher = crypto.createHash('sha256');
  const size = Math.max(64, Math.trunc(batchSize));
  for (let start = 0; start < eventCount; start += size) {
    const end = Math.min(eventCount, start + size);
    const batch = new Array(end - start);
    let chunkStr = '';
    for (let i = start; i < end; i += 1) {
      const ev = buildCalibratedStratumEvent(i, strata[i]);
      batch[i - start] = ev;
      chunkStr += (i === 0 ? '' : '\n') + JSON.stringify(ev);
    }
    hasher.update(chunkStr);
    await onBatch(batch, start, end);
  }
  return hasher.digest('hex');
}

export function generateMultiLogsourceCorpus(eventCount = 5000, { seed = BENCH_SEED } = {}) {
  if (!Number.isInteger(eventCount) || eventCount < 1) {
    throw new Error(`ERR_BENCH_GENERATOR: eventCount must be a positive integer, got ${String(eventCount)}`);
  }
  const rng = mulberry32(seed ^ 0x517cc1b7);

  const templates = [
    (i) => ({
      class_uid: 1007,
      category_uid: 1,
      event_code: '1',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: i % 10 === 0
        ? 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'
        : 'C:\\Windows\\System32\\cmd.exe',
      parent_process_name: 'C:\\Windows\\System32\\services.exe',
      original_file_name: i % 10 === 0 ? 'PowerShell.EXE' : 'Cmd.Exe',
      process_cmd_line: i % 10 === 0
        ? 'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBuAHYAbwBrAGUALQBTAGMAcgBpAHAAdAA='
        : 'cmd.exe /c whoami /all',
      actor_user_name: `synth_user_${pad2(i % 24)}`,
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      integrity_level: 'High',
      raw_message: 'Synthetic Windows process creation event',
    }),
    (i) => ({
      class_uid: 1007,
      category_uid: 1,
      event_code: '10',
      logsource_product: 'windows',
      logsource_category: 'process_creation',
      process_name: 'C:\\Tools\\procdump.exe',
      source_image: 'C:\\Tools\\procdump.exe',
      target_image: i % 5 === 0 ? 'C:\\Windows\\System32\\lsass.exe' : 'C:\\Windows\\System32\\svchost.exe',
      granted_access: '0x1010',
      actor_user_name: `synth_admin_${pad2(i % 12)}`,
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic Windows process access event',
    }),
    (i) => ({
      class_uid: 1001,
      category_uid: 1,
      event_code: '11',
      logsource_product: 'windows',
      logsource_category: 'file_event',
      process_name: 'C:\\Windows\\System32\\rundll32.exe',
      file_path: `C:\\Users\\Public\\synth_stage_${pad2(i % 16)}.ps1`,
      actor_user_name: `synth_user_${pad2(i % 24)}`,
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic Windows file creation event',
    }),
    (i) => ({
      class_uid: 201001,
      category_uid: 2,
      event_code: '13',
      logsource_product: 'windows',
      logsource_category: 'registry_event',
      process_name: 'C:\\Windows\\System32\\reg.exe',
      reg_key: `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\SynthAgent${pad2(i % 16)}`,
      reg_details: 'C:\\ProgramData\\Synth\\agent.exe --silent',
      event_type: 'SetValue',
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic Windows registry modification event',
    }),
    (i) => ({
      class_uid: 4001,
      category_uid: 4,
      event_code: '3',
      logsource_product: 'windows',
      logsource_category: 'network_connection',
      process_name: 'C:\\Windows\\System32\\certutil.exe',
      src_ip: `10.10.${(i % 8) + 1}.${(i % 200) + 10}`,
      dst_ip: `198.51.100.${(i % 200) + 10}`,
      dst_port: i % 4 === 0 ? 4444 : 443,
      protocol: 'tcp',
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic Windows network connection event',
    }),
    (i) => ({
      class_uid: 4003,
      category_uid: 4,
      event_code: '22',
      logsource_product: 'windows',
      logsource_category: 'dns_query',
      process_name: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      dns_query: `telemetry-${pad2(i % 20)}.corp.example`,
      query_results: `type:A;203.0.113.${(i % 200) + 10}`,
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic Windows DNS query event',
    }),
    (i) => ({
      class_uid: 1009,
      category_uid: 1,
      event_code: '4104',
      logsource_product: 'windows',
      logsource_category: 'ps_script',
      script_block: i % 3 === 0
        ? 'Invoke-WebRequest -Uri https://staging.corp.example/payload.ps1 -UseBasicParsing'
        : 'Get-Process | Select-Object -First 5',
      actor_user_name: `synth_user_${pad2(i % 24)}`,
      host_name: `SYNTH-WIN-${pad2(i % 32)}`,
      raw_message: 'Synthetic PowerShell script block event',
    }),
    (i) => ({
      class_uid: 1000,
      category_uid: 1,
      event_code: 'SYSCALL',
      logsource_product: 'linux',
      logsource_category: 'auditd',
      process_name: i % 4 === 0 ? '/usr/bin/sudo' : '/usr/bin/curl',
      process_cmd_line: i % 4 === 0
        ? 'sudo -l'
        : 'curl -fsSL https://mirror.corp.example/install.sh',
      actor_user_name: `lnx_user_${pad2(i % 16)}`,
      host_name: `synth-lnx-${pad2(i % 16)}.example`,
      unmapped: {
        SYSCALL: 'execve',
        cwd: '/tmp',
        key: 'synth_audit',
      },
      raw_message: 'Synthetic Linux auditd syscall event',
    }),
    (i) => ({
      class_uid: 1000,
      category_uid: 6,
      event_code: 'AwsApiCall',
      logsource_product: 'aws',
      logsource_category: 'cloudtrail',
      src_ip: `203.0.113.${(i % 200) + 10}`,
      actor_user_name: `aws_role_${pad2(i % 16)}`,
      host_name: 'aws-cloudtrail-synth',
      unmapped: {
        eventSource: 'iam.amazonaws.com',
        eventName: i % 3 === 0 ? 'CreateAccessKey' : 'ListUsers',
        awsRegion: 'me-central-1',
        userAgent: 'aws-cli/2.15.0',
      },
      raw_message: 'Synthetic AWS CloudTrail event',
    }),
    (i) => ({
      class_uid: 4002,
      category_uid: 4,
      event_code: 'HTTP',
      logsource_product: 'web',
      logsource_category: 'proxy',
      src_ip: `10.20.${(i % 8) + 1}.${(i % 200) + 10}`,
      dst_ip: `192.0.2.${(i % 200) + 10}`,
      dst_port: 443,
      http_method: i % 2 === 0 ? 'GET' : 'POST',
      http_uri: `/api/v1/healthcheck?node=${pad2(i % 20)}`,
      http_user_agent: 'SynthAgent/1.0',
      http_host: 'portal.corp.example',
      http_status: 200,
      raw_message: 'Synthetic web proxy event',
    }),
  ];

  const order = new Array(eventCount);
  for (let i = 0; i < eventCount; i += 1) order[i] = i;
  for (let i = eventCount - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  const events = new Array(eventCount);
  const logsourceBreakdown = {};
  for (let idx = 0; idx < eventCount; idx += 1) {
    const templateIdx = order[idx] % templates.length;
    const baseEv = templates[templateIdx](idx);
    const ev = {
      event_uid: `ml-ev-${String(idx).padStart(7, '0')}`,
      time: new Date(Date.UTC(2026, 11, 15, 0, 0, 0) + idx * 100).toISOString(),
      severity_id: 2,
      ...baseEv,
    };
    events[idx] = ev;
    const lsKey = `${ev.logsource_product}/${ev.logsource_category}`;
    logsourceBreakdown[lsKey] = (logsourceBreakdown[lsKey] ?? 0) + 1;
  }

  return {
    events,
    eventCorpusSha256: hashEvents(events),
    logsourceBreakdown,
  };
}

export function hashEvents(events) {
  const hasher = crypto.createHash('sha256');
  for (let i = 0; i < events.length; i += 1) {
    hasher.update((i === 0 ? '' : '\n') + JSON.stringify(events[i]));
  }
  return hasher.digest('hex');
}

export function hashRuleSet(rules) {
  return sha256Hex(rules.map((r) => (typeof r === 'string' ? r : r.yaml)).join('\n---\n'));
}

export function computeCorpusSha256(eventCorpusSha256, ruleCorpusSha256) {
  return sha256Hex(`${String(eventCorpusSha256)}:${String(ruleCorpusSha256)}`);
}

export function computeSelectivitySummary(matchesByRuleId, ruleIds, totalEvents) {
  if (!Array.isArray(ruleIds) || ruleIds.length === 0) {
    throw new Error('ERR_BENCH_SELECTIVITY: ruleIds must be a non-empty array');
  }
  if (!Number.isInteger(totalEvents) || totalEvents <= 0) {
    throw new Error(`ERR_BENCH_SELECTIVITY: totalEvents must be positive, got ${String(totalEvents)}`);
  }

  let rulesWithZeroMatches = 0;
  let rulesAt100PctMatches = 0;
  const pcts = [];

  for (const ruleId of ruleIds) {
    const hits = matchesByRuleId[ruleId];
    const count = Array.isArray(hits) ? hits.length : 0;
    if (count === 0) rulesWithZeroMatches += 1;
    if (count >= totalEvents) rulesAt100PctMatches += 1;
    pcts.push((count / totalEvents) * 100);
  }

  const sorted = [...pcts].sort((a, b) => a - b);
  const sum = pcts.reduce((acc, x) => acc + x, 0);

  const minRuleSelectivityPct = roundNum(sorted[0], 4);
  const maxRuleSelectivityPct = roundNum(sorted[sorted.length - 1], 4);
  const medianRuleSelectivityPct = roundNum(quantileSorted(sorted, 0.5), 4);
  const meanRuleSelectivityPct = roundNum(sum / pcts.length, 4);

  const allWithinBounds =
    rulesWithZeroMatches === 0 &&
    rulesAt100PctMatches === 0 &&
    minRuleSelectivityPct >= 0.5 &&
    maxRuleSelectivityPct <= 5.0;

  return {
    totalRules: ruleIds.length,
    totalEvents,
    rulesWithZeroMatches,
    rulesAt100PctMatches,
    minRuleSelectivityPct,
    maxRuleSelectivityPct,
    medianRuleSelectivityPct,
    meanRuleSelectivityPct,
    allWithinBounds,
  };
}
