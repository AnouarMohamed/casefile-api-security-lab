# Delivery plan and evidence criteria

## 1. Exam narrative

Use a synthetic incident report and four identities to explain three authorization boundaries. The report owner and granted reviewer are legitimate clients. An unrelated investigator probes object, function, and property access.

## 2. Implementation

Build one Python FastAPI implementation with explicit `before` and `after` policies. Start each policy in its own Docker Compose service and database volume. Keep network access on host loopback ports.

## 3. Reproducible comparison

Run identical requests against each service after a fixture reset. Check HTTP status, response contents, persisted role, legitimate operations, and denied-action audit entries. Fail the command on any unexpected result.

## 4. Presentation artifacts

Commit a Bruno collection and two environments. Generate machine-readable JSON and a browser-ready HTML report from the actual responses. Capture screenshots only after opening the generated report and live API documentation in a browser.

## Acceptance

- Both Docker services healthy after clean reset.
- Three baseline policy failures demonstrated by observed responses.
- Three hardened policy checks verified by observed responses or persisted state.
- Owner, reviewer, administrator, and profile bio workflows pass.
- Hardened denial events appear in the audit trail.
- JSON, HTML, and screenshots correspond to a real run and identify its commit.
