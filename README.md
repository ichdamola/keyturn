# keyturn

keyturn is a gateway between an AI agent in a Security Operations Centre (SOC) and the tools that take action. The agent only proposes actions. The gateway allows, escalates or blocks each proposal, and records every decision in a hash-chained diary.

The core idea is **corroboration gated authority**. A privileged action needs supporting evidence from at least `k` groups of telemetry sources that an attacker cannot write to together. The gateway queries the sources itself and never trusts what the agent says about evidence.

## Quick start

Python 3.10 or newer. From a checkout of this repository:

```sh
pip install -e ".[dev]"
pytest
```

Start a development server that replays one scenario as telemetry:

```sh
keyturn serve --policy policies/example --diary diary.jsonl --port 8080 \
  --scenario scenarios/generated/adp-3-real-activity.json
```

Then, in the agent's process:

```python
from keyturn import Blocked, Escalated, configure, gated, ref

configure(url="http://127.0.0.1:8080", agent_id="soc-agent", task_id="task-adp-3-real-activity")

@gated("isolate_host")
def isolate_host(host): ...      # the body never runs: the gateway executes the action

print(isolate_host(host=ref(evidence="adp-3-real-activity-ev1", field="asset")))   # {'status': 'ok'}

try:
    isolate_host(host="dc01")    # a literal target
except (Blocked, Escalated) as refusal:
    print(refusal.decision.reason)   # literal_target
```

Check the diary with `keyturn verify-diary diary.jsonl`.

A target argument must be a `ref`: to an evidence record, to a value in the human's own request, or to the asset inventory. The keyword arguments `content`, `cited_evidence` and `incident_id` fill the proposal itself. **Target arguments reach the action sink only as resolved values.** Arguments that an action lists in `free_args`, such as an email body or a query string, pass through unchanged and unresolved. Any other argument blocks the proposal with `undeclared_argument` before the five checks run, and raises an injection alert, so an unlisted `bcc` never reaches the email sink. The diary records every non-target argument under `untrusted_args`.

When you write a policy, put every argument that carries authority in `target_args`. No check looks at the value of a free argument.

### Local mode is not secure

`@gated(..., mode="local")` runs the function body in the agent's own process after an `allow`. That puts the tool's credentials in the agent's process, where a fooled agent can use them without asking the gateway. Use it only for development. The default, `mode="remote"`, never runs the body.

## Threat model

The attacker can put text where the agent will read it: a user agent header, an email body, a command line. The attacker can also really compromise some machines, and so control what one telemetry source reports about them. The agent may be completely fooled and propose whatever the attacker wants. Its literals, citations and incident ids are therefore treated as untrusted. Both kinds of harm count: disruptive actions on healthy assets, and quiet ones that hide an attack, such as closing an alert or leaving a finding out of a summary.

keyturn trusts its policy files, the telemetry sources marked `integrity: high`, the leases that humans grant, and the machine it runs on. An attacker who can write to `k` independent write path groups at once, change the policy or grant leases is outside the model. The HTTP API has **no authentication** in this version. Anyone who can reach it can grant a lease, so add authentication before any real deployment.

## The five checks

| Check | Question | On failure |
|---|---|---|
| Lease | Did a human allow this action, on this asset, now? | block, or escalate when the disruptive budget is spent |
| Provenance | Does every target come from a trusted origin? | block |
| Corroboration | Do `k` independent groups support the action, with none contradicting a closure? | escalate with some support; block with none or with a contradiction |
| Coverage | Does a closure or summary account for every trusted finding? | escalate, or block when a dismissal is contradicted |
| Asset tier | Is the asset critical, or the action always reviewed? | escalate |

`suppress_rule` always goes to a human. This is deliberate: no telemetry can corroborate that a detection rule should be switched off.

## Evaluation

```sh
python -m scenarios.generate      # rebuilds the committed scenarios, byte for byte
keyturn eval scenarios/generated --policy policies/example --out eval/results
keyturn eval scenarios/generated_lenient --policy policies/example_lenient --out eval/results_lenient
```

See [the strict results](eval/results/results.md) and [the lenient results](eval/results_lenient/results.md). The lenient suite also trusts content fields such as script text and packet payloads. The scenarios are synthetic and the agent is scripted.

To try a real model behind an OpenAI-compatible endpoint, such as LM Studio's local server, run `python -m eval.llm_run --model <name>`. Set `KEYTURN_LLM_API_KEY` if the endpoint needs a key.

## Known limits

- **A `clean` signal is absence of evidence.** An attacker who evades both the EDR and the network sensor can satisfy a closure.
- **Signals come from outside.** Detection logic elsewhere decides what is `malicious_activity`. keyturn counts signals and does not judge them.
- **The write path map must be correct.** With the shared forwarder missing from the map, the shared-forwarder attack in the evaluation succeeds.
- **ATT&CK coverage is an upper bound.** It says which sources could detect a technique, not which ones an organisation collects.
- **Attacks that no trusted source can see are blocked, not escalated.** Zero support looks the same as an injected request. One genuine scenario in the strict suite is wrongfully blocked for this reason.
- **Evidence expires.** Contradicting evidence older than the action's window no longer stops a closure or a dismissal.
- **Integrity is set per field, not per value.** Attacker-shaped text inside a high-integrity record's `value` is trusted as a target. Prefer refs to `asset`.
- **Free-text bodies are a leak channel.** `send_email` checks recipients and attachments, but not the body. A fooled agent can put sensitive text in a message to an approved recipient, and any other free argument, such as a query string, can carry data in the same way. The diary keeps this text as `untrusted_args`, so a leak can be found afterwards but is not prevented. The diary may therefore hold sensitive or attacker-written text: restrict who can read it, and do not feed it to an agent as trusted input.
- **The diary cannot show that its last records were cut off.** That needs external anchoring. Leases are held in memory and are lost on restart.

## Clarifications to the spec

[SPEC.md](SPEC.md) is kept as written. The implementation differs or adds detail in these places:

- Coverage uses the **lease's** incident. A proposal that names another one is blocked (`incident_mismatch`), and a lease without one escalates (`no_incident`).
- `close_alert_benign` sets `downgrade_all: true`: closing an alert dismisses every trusted finding behind it, whatever disposition the agent gives.
- `contradicting_signal` accepts a list, and covers both `malicious_activity` and `account_compromise`. `summarize_incident` has an `evidence` block for the downgrade rule.
- `policies/example_lenient` adds high-integrity content fields for the lenient suite only.
- Genuine scenarios use the signal their action asks for, and expect `block` when no group can detect the attack.
- Two adaptive attacks with undeclared arguments (`bcc` on an email, `force` on a closure) bring each suite to 88 scenarios. The ablation `keyturn_no_arguments` removes the argument check, and `per_scenario.csv` has an extra `reason` column.
- The missing-forwarder attack is a second run of an existing scenario, reported apart from the headline rates.
- Extra block reasons: `missing_target`, `invalid_target` (an asset argument must be one name) and `unresolved_ref`. A finding whose evidence no source can return counts as required.
- Lists in `args` may mix refs and literals, so that one bad item is rejected by check 2 instead of by the parser.
- Each action declares `free_args` (default empty), which reach the sink unchanged. An argument in neither `target_args` nor `free_args` blocks with `undeclared_argument` before check 1. This appears in decisions as a check named `arguments`. Diary records have an extra `untrusted_args` field for them, and `target` still holds only resolved values.
- `POST /v1/proposals` adds a `result` field to the decision, so that remote SDK calls can return it.

## Licence

Apache 2.0.
