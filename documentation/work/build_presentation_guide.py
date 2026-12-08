from pathlib import Path
from docx import Document
from docx.shared import Inches,Pt,RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
out=Path(__file__).resolve().parents[1]/'output'
d=Document();s=d.sections[0];s.top_margin=s.bottom_margin=s.left_margin=s.right_margin=Inches(1)
s.page_width=Inches(8.5);s.page_height=Inches(11)
for name in ['Normal','Title','Heading 1']:
 st=d.styles[name];st.font.name='Times New Roman';st.font.size=Pt(12);st.font.color.rgb=RGBColor(0,0,0)
 st.paragraph_format.line_spacing=1.5;st.paragraph_format.space_after=Pt(8)
 for tag in ['ascii','hAnsi','cs','eastAsia']:st.element.get_or_add_rPr().rFonts.set(qn('w:'+tag),'Times New Roman')
for el in list(d.styles.element.iter(qn('w:pBdr'))):el.getparent().remove(el)
parts=[
('0:00–2:00','Arianna Bell','Problem and project overview','Report pages 1–4; progress timeline in figure 1.',
'''Our project is an adaptive AI firewall prototype for administrators who need to review unusual network activity without interrupting legitimate work. The problem is that unusual behavior does not always mean an attack. For example, a backup may create a lot of traffic, while suspicious activity may contact many destinations and ports without a large connection count.

We combine two parts. The AI component identifies patterns that differ from a normal baseline. The cybersecurity component controls the response through administrator review, a specific rule scope, a time limit, and recovery options.

Our research and planning led to a staged design. First, we defined the requirements and architecture. The October demonstration report documented synthetic detection results and terminal alerts. In November, we connected detection to the simulated response process and built the browser dashboard.

The current prototype can generate traffic records, train a model, create alerts, and let a reviewer approve or reject a temporary simulated block. It can also undo a rule and record its expiry. The traffic is synthetic and no real packets are blocked. Peyton will explain how the AI works and how we evaluated it.''',
'0:00–0:35 problem; 0:35–1:10 AI and cybersecurity roles; 1:10–1:45 timeline; hand off by 2:00.'),
('2:00–4:00','Peyton Bethune','Research and AI results','Report pages 8–10; partition chart, score example, and results graph in figures 3–5.',
'''We use Isolation Forest to identify unusual combinations of traffic measurements. The research idea is that unusual observations are often easier to separate through random partitions. Our implementation uses 200 trees and six features: connections, bytes, packets, average duration, unique destinations, and unique destination ports.

We train on 120 benign windows. We use forty separate validation windows to select the alert cutoff, then evaluate forty held-out test windows. Each observation represents five minutes of traffic from one source. Sessions and time periods stay separate across these partitions.

The score example is about 6.5 percent above its cutoff. That means the model found the observation unusual enough to flag. It does not mean a 6.5 percent chance of attack, and it is not an attack-severity rating.

In our synthetic test, Isolation Forest found all sixteen suspicious windows with no false alerts. The tuned connection-count rule also found sixteen, but generated twenty false alerts. These results show that the supplied feature combinations help separate our scenarios. They do not establish perfect real-world security. We still need independent lab traffic and repeated evaluation. Jaydon will show how those detections connect to the application.''',
'2:00–2:40 research and features; 2:40–3:10 data split; 3:10–3:35 score; 3:35–4:00 results and handoff.'),
('4:00–6:00','Jaydon Linsey','Architecture and prototype improvements','Report pages 5–6 and figure 2. Have the dashboard already running before the presentation.',
'''The architecture starts with synthetic CSV flow records. The Python backend validates the input and groups it into five-minute source windows. The model scores those windows, and an observation above the cutoff becomes an alert with supporting evidence.

The alert goes to the dashboard, where an administrator can examine the source, connection count, destinations, and ports. The reviewer selects one destination scope and a duration before approving or rejecting the response. The browser calls the same backend rule operations used by our terminal demonstration.

One improvement was connecting the complete workflow. Earlier, the model demonstration stopped after creating alerts. The terminal demonstration now includes scripted approval, undo, and expiry. The browser version lets the presenter make those decisions with real clicks.

We also improved readability. The dashboard shows Review needed and the percentage above cutoff, keeps the raw scores available, and shows Central Time for alert windows and decision history. Active simulated rules have countdowns and an Undo button. The audit history shows what happened and when.

The dashboard reads stored results generated at startup. It does not capture live traffic. Chiemela will demonstrate the review controls and explain the cybersecurity safeguards.''',
'4:00–4:40 architecture; 4:40–5:10 review flow; 5:10–5:45 improvements; browser handoff by 6:00.'),
('6:00–8:00','Chiemela Uzoigwe','Cybersecurity controls and browser demonstration','Report pages 11–14 and figure 6. Use an untouched alert and choose 15 seconds.',
'''The cybersecurity safeguard is that detection does not immediately activate a rule. The administrator should check whether a backup, update, or authorized task explains the unusual activity. They also need to examine the proposed destination and port before approving it.

I will enter a reviewer name and select a fifteen-second rule. When I approve this alert, a simulated rule becomes active. Notice its scope and countdown. I can undo that rule, and the audit history records the action. I will approve another alert and let its rule expire. I can also reject a proposal when the activity is legitimate.

These controls support a reversible decision process. However, the rules are database records, not commands applied to a real firewall. Reviewer names are audit labels, not authenticated accounts. The local server checks requests, but it is not designed as a public administrative service.

The demonstration shows how AI evidence can support a controlled cybersecurity response. A real deployment would also need authentication, protected audit records, and verified firewall enforcement. Majesty will summarize our progress and next steps.''',
'6:00–6:25 explain safeguards; 6:25–7:25 approve, undo, approve another and wait for expiry; 7:25–8:00 limitations and handoff. Skip terminal output if time is tight.'),
('8:00–10:00','Majesty Milligan','Progress verification and next steps','Report pages 4–5, 16, and 18. Return to the timeline or results graph.',
'''Our progress is visible in the retained project materials. The planning stage defined the problem and requirements. The October report documented a working detection demonstration. The November version connected detection to response and added the interactive dashboard.

The main improvements are live review decisions, clearer detection evidence, active-rule countdowns, undo, expiry, and a visible audit history. These changes make the prototype easier to explain and demonstrate. They also make it easier to see the boundary between an AI alert and an administrator-approved response.

We verified the current project with eighteen passing automated tests. They cover traffic validation, data separation, model behavior, rule transitions, and the dashboard HTTP workflow. Passing those tests does not replace a security assessment, real-traffic evaluation, or a usability study.

Our next AI step is to evaluate independent lab traffic and measure how results vary across scenarios. Our next cybersecurity step is to connect a sandbox firewall adapter and verify that approved rules are applied and removed correctly. We also need authenticated users and protected audit history.

Our completed result is a reproducible AI and cybersecurity prototype with human review and reversible simulated response. It demonstrates the full decision pipeline while keeping its current limitations clear. Thank you.''',
'8:00–8:35 progress; 8:35–9:05 improvements; 9:05–9:30 tests; 9:30–10:00 next steps and close.')]
for i,(slot,name,topic,visual,script,timing) in enumerate(parts):
 p=d.add_paragraph('Ten Minute Presentation Guide' if i==0 else 'Team Down South Presentation Guide','Title')
 if i:p.paragraph_format.page_break_before=True
 d.add_paragraph(f'{slot}  |  {name}','Heading 1')
 d.add_paragraph(topic,'Heading 1')
 d.add_paragraph('Visual cue: '+visual)
 for para in script.split('\n\n'):d.add_paragraph(para)
 p=d.add_paragraph('Timing: '+timing)
 if i==0:d.add_paragraph('Rehearse once with a timer. The five slots total ten minutes, including transitions and the browser demonstration. These are speaking notes, not additional report pages.')
for el in list(d.element.iter(qn('w:pBdr'))):el.getparent().remove(el)
d.core_properties.author='Team Down South'
d.save(out/'Team_Down_South_Ten_Minute_Presentation_Guide.docx')
print('Created five speaker sections')
