# DPIA worksheet

**Organization:** [name]  
**Tool:** amhaeng  
**Date:** [date]  
**Author:** [name, role]

Fill the blanks. This sheet does not certify that the deployment is lawful.

## What this is

amhaeng reads hiring material the person already sent and returns a score plus a briefing. The scope is claims connected with the DPRK, Iran, Russia, and China (PRC). A score is a lead for a person. It is not a verdict and not a nationality.

## 1. What is processed

| Field | Answer |
| --- | --- |
| Material | Résumé, chat, LinkedIn Save-to-PDF, public GitHub login, take-home, documents the person sent |
| Who runs it | [team] |
| Where it runs | [machine. Default mode does not open a port and does not send mail. Optional remote mode listens only when the operator starts it.] |
| Retention | [how long the HTML briefing and the JSON stay, and who can open them] |
| Search keys | [which official APIs, if any. Keys must not be written into the report.] |

## 2. Why this processing

[Say why a human review of the claim is not enough on its own, and why this volume needs the tool. If you cannot say that, do not deploy.]

## 3. Risks to the person

1. A reviewer treats the score as a rejection. The use policy forbids that.
2. A language note is read as nationality. The product keeps that weight at 0 unless an explicit claim contradicts it, and `nationality_inferred` stays false.
3. A person under coercion is treated as a suspect. `victim_circumstance` and `defector_possibility` are non-scoring notices. Write here how your team handles them: [process].
4. The allowlist is pointed at the wrong folder. [who checks `AMHAENG_ALLOWED_DIRS`]

## 4. Basis and notice

Lawful basis: [the hiring review of material the person provided, or another basis counsel names].  
Applicant notice given: [yes/no, and where. See `docs/templates/CANDIDATE_NOTICE.md`.]  
Counsel review: [name, date].

## 5. Decision

[ ] Deploy, with the limits above.  
[ ] Do not deploy.  
[ ] Deploy only after [change].

Signed: [name]  
Date: [date]
