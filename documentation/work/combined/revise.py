from pathlib import Path
import content
# Expand the three closing sections into substantive individual pages.
last=content.PAGES.pop()
extra=[
'''The evaluation also has a small denominator. Sixteen labeled suspicious windows and twenty-four benign windows cannot represent every device role, workload, or attack technique. Perfect precision and recall on this constructed sample should be reported alongside the sample size, rather than presented as expected operational performance. A detector may respond differently when ordinary traffic includes new services, administrative scans, large updates, and changes in working hours.

The workflow has separate detection and response risks. A missed anomaly may leave suspicious activity unreviewed; a false alert consumes reviewer time. An incorrectly scoped real rule could interrupt a service even if the alert itself was reasonable. The current destination preview helps the reviewer examine that scope, but its effect on decision quality has not been measured. Repeated alerts could also create fatigue because broad event correlation is absent.

The local interface is appropriate for a controlled demonstration. Its request checks do not provide user authentication or role-based access. A person with sufficient access to the local database can change history. Loading an untrusted model artifact introduces another trust boundary. These limitations matter before moving the same workflow into a shared environment.

Finally, a running countdown is not an independent guarantee of removal. The current server reconciles simulated expiry while running and after reopening. A future enforcement service must detect and report failed application or removal, verify the device state, and preserve management access during failures. Until those behaviors are tested, the project demonstrates a decision process rather than network containment.''',
'''The next detection experiment should use independently collected, authorized lab sessions that include both suspicious scenarios and difficult benign activity. Backup jobs, software deployment, legitimate administrative scans, and different device roles would test whether the six-feature representation remains useful. The final test sessions must remain separate while model settings and the cutoff are chosen. Report confusion-matrix counts with precision, recall, F1, false-positive rate, and the number of windows evaluated.

Operational measurements should include time to build features, score a window, create an alert, and complete review. Because the current observation spans five minutes, processing speed alone would not establish immediate detection. Record the windowing delay separately from computation and human decision time. Repeat collections would show whether results are stable rather than dependent on one synthetic scenario.

A formative administrator study should ask participants to interpret evidence, identify the proposed destination and port, approve an appropriate duration, undo an action, and explain expiry. Record incorrect scope choices and misunderstood scores as well as task completion. The five-person study proposed in the research is an initial usability exercise, not a statistically representative validation [1].

Implementation should proceed through a sandbox adapter with a clearly restricted test network. Confirm a rule was installed before labeling it active, verify removal after undo or expiry, and record failures explicitly. Exercise restarts and loss of connectivity. Authenticated reviewer identities, protected logging, and a reviewed retention policy should accompany shared use. Only after these checks should the team consider broader collection, additional adapters, or controlled model updates.''',
'''The AI component is explicit: Isolation Forest learns patterns from benign training windows and assigns unusualness scores to new feature vectors. Validation labels select an alert cutoff, and a separate held-out partition measures the frozen pipeline. The recorded synthetic comparison shows why evaluating against simple connection-count rules matters. It supplies evidence for the chosen demonstration scenarios without establishing real-world attack detection.

The cybersecurity component extends beyond generating an alert. Evidence identifies the source, time window, and traffic measurements. Scope preview makes the intended restriction inspectable. Approval keeps a person responsible for the response; duration, undo, and expiry make the simulated action temporary and recoverable. The audit history makes the sequence visible, while its local mutability and unauthenticated reviewer labels define clear limits.

The project has progressed from problem framing and competitive research to feature extraction, model evaluation, terminal demonstrations, and an interactive browser workflow. Later improvements make the score easier to discuss, display alert and decision times in Central Time, and connect review actions to visible state changes. The documented eighteen-test run supports specific implementation behaviors rather than a claim of complete security.

For a ten-minute presentation, the strongest demonstration connects these elements in one example. Show why a window needs review, explain the difference between unusualness and maliciousness, inspect a proposed scope, approve a short simulated rule, and show undo or expiry in history. 

The next stage should prioritize independent evidence and reliable operation. More representative data, administrator feedback, authenticated decisions, and verified sandbox enforcement would test the assumptions that the current prototype makes visible. '''
]
for (heading,text),addition in zip(last,extra):
 content.PAGES.append([(heading,text+'\n\n'+addition)])
# Add a concrete explanation while keeping the existing model page balanced.
section=content.PAGES[7][0]
text=section[1]
start=text.index('Controlled baseline learning remains important.')
text=text[:start]+'''For example, many flows to one backup server may have high volume but low destination and port diversity. A window reaching many hosts and ports has a different six-feature pattern. Across random trees, an uncommon combination may be isolated in fewer splits. The model does not contain a rule that every scan is malicious; it measures how readily a window separates from the learned baseline. Human review supplies the operational context. There is no continuous retraining or drift-monitoring service in the current implementation [3].'''
content.PAGES[7][0]=(section[0],text)
p=Path(__file__).with_name('content_revised.py')
p.write_text('PAGES = '+repr(content.PAGES)+'\nFIGURES = '+repr(content.FIGURES)+'\nREFS = '+repr(content.REFS)+'\n')
b=Path(__file__).with_name('build.py').read_text()
b=b.replace('from content import','from content_revised import')
b=b.replace("h.add_run('Linsey et al. ')", '# Header contains only the page number.')
b=b.replace('17 November 2026','18 November 2026')
b=b.replace("'References\\t19'","'References\\t21'")
b=b.replace('Team_Down_South_Adaptive_Firewalls_Combined_Report.docx','Team_Down_South_Adaptive_Firewalls_Revised_20_Content_Pages.docx')
Path(__file__).with_name('build_revised.py').write_text(b)
