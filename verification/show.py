import pathlib,json,subprocess
d=pathlib.Path(__file__).parent;q=subprocess.run(['go','test','-p=2','-json','-count=1','./...'],cwd=d/'contract',capture_output=True)
print('Bounded file scan checks\nSynthetic streams and local whole-file comparisons.\n')
labels={'TestEveryCutMatchesFullScan':'All split positions','TestDelayedGlobalKeywordPreservesEarlierMatch':'Delayed keyword preserves match','TestDuplicateTextRetainsDistinctSpans':'Repeated text keeps byte spans','TestFileBoundariesStayIndependent':'Independent file boundaries','TestUnboundedRuleRejectedBeforeRead':'Unbounded rule rejected','TestCancelledScanIsPartial':'Cancellation stays partial','TestDefaultOutputRedactsSecret':'Default output redaction','TestWorkingBufferRemainsBounded':'Working buffer bound'}
rows=[]
for line in q.stdout.splitlines():
 if not line.startswith(b'{'):continue
 e=json.loads(line)
 if e.get('Test') in labels and e.get('Action') in ['pass','fail']:rows.append((e['Action'],labels[e['Test']]))
for status,label in rows:print(('PASS  ' if status=='pass' else 'FAIL  ')+label)
if len(rows)!=8:print(q.stderr.decode(errors='replace'));raise SystemExit(2)
w=json.loads((d/'contract/delayed-keyword-result.json').read_text())
print('\nWhole-file findings:',w['whole_file_findings'],' Stream findings:',w['stream_findings'])
print('Stream status:',w['stream_status'],' Rule eligible:',w['rule_eligible'])
print('Passed:',sum(x[0]=='pass' for x in rows),' Failed:',sum(x[0]=='fail' for x in rows))
raise SystemExit(q.returncode)
