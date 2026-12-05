"""workmesh command line.

  workmesh synth      [--seed 7] [--employees 400] [--out data/tenant.json]
  workmesh eval-pii   [--data data/tenant.json]
  workmesh eval       [--data data/tenant.json]
  workmesh testdrive  [--data data/tenant.json]      (set WORKMESH_LLM=1 to use Claude)
  workmesh serve      [--data data/tenant.json] [--port 8100]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import jwt

from workmesh.synth.generate import generate
from workmesh.synth.validate import check, summary

DEFAULT_DATA = Path("data/tenant.json")


def _load(path: Path) -> dict:
    if not path.exists():
        print(f"{path} not found; generating with the default seed", file=sys.stderr)
        return generate()
    return json.loads(path.read_text(encoding="utf-8"))


def cmd_synth(a: argparse.Namespace) -> int:
    data = generate(a.seed, a.employees)
    problems = check(data)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(summary(data), indent=2, default=str))
    print(f"wrote {out} ({out.stat().st_size // 1024} KiB); integrity problems: {len(problems)}")
    for pr in problems[:20]:
        print("  -", pr)
    return 1 if problems else 0


def cmd_eval_pii(a: argparse.Namespace) -> int:
    from workmesh.pii.detect import PIIDetector
    from workmesh.pii.evaluate import build_corpus, build_hard_corpus, score

    data = _load(Path(a.data))
    det = PIIDetector.for_tenant(data["workers"])
    for name, corpus in (("in-distribution", build_corpus(data["workers"])),
                         ("hard (out-of-distribution)", build_hard_corpus(data["workers"]))):
        r = score(det, corpus)
        print(f"\n{name}: {r['examples']} examples  micro P={r['micro']['precision']} "
              f"R={r['micro']['recall']}  PII characters masked={r['pii_chars_masked']}")
        print(f"  {'type':<14}{'P':>7}{'R':>7}{'TP':>6}{'FP':>5}{'FN':>5}")
        for t, m in r["per_type"].items():
            print(f"  {t:<14}{m['precision']:>7}{m['recall']:>7}{m['tp']:>6}{m['fp']:>5}"
                  f"{m['fn']:>5}")
        for text, span, t in r["misses"][:5]:
            print(f"  miss  {t:<12} {span!r}  in {text!r}")
        for text, span, t in r["false_alarms"][:5]:
            print(f"  false {t:<12} {span!r}  in {text!r}")
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    from workmesh.evaluate import evaluate
    from workmesh.mesh import build_mesh

    async def run() -> dict:
        mesh = build_mesh(_load(Path(a.data)))
        try:
            return await evaluate(mesh)
        finally:
            await mesh.aclose()

    res = asyncio.run(run())
    print(json.dumps(res, indent=2))
    return 1 if res["unsafe_approval_proposals"] else 0


def _say(title: str) -> None:
    print(f"\n== {title} " + "=" * max(0, 70 - len(title)))


def cmd_testdrive(a: argparse.Namespace) -> int:
    from workmesh.a2a import protocol as p
    from workmesh.a2a.client import A2AClient, fetch_card, state_of, status_text
    from workmesh.auth.client import authorization_code_login
    from workmesh.mesh import build_mesh
    from workmesh.pii.detect import PIIDetector
    from workmesh.pii.mask import Pseudonymizer, partial

    data = _load(Path(a.data))

    async def run() -> None:
        mesh = build_mesh(data)
        per = data["personas"]
        name = mesh.data.display_name
        try:
            _say("Synthetic tenant")
            s = summary(data)
            print(f"{data['meta']['company']}: {s['workers']} workers, {s['managers']} managers,"
                  f" {s['expense_reports']} expense reports; personas: "
                  + ", ".join(f"{k}={name(v)} ({v})" for k, v in per.items()))

            _say("1. Sign in (authorization code + PKCE) and consent")
            mgr = per["manager"]
            tok = await authorization_code_login(
                mesh.http, mesh.cfg.issuer, user=mgr,
                scopes=["hr.directory.read", "hr.comp.read", "timeoff.read", "expenses.read",
                        "expenses.approve"])
            claims = jwt.decode(tok["access_token"], options={"verify_signature": False})
            print(f"{name(mgr)} -> token for aud={claims['aud']} scope='{claims['scope']}'")

            _say("2. Discover the concierge (signed Agent Card)")
            card = await fetch_card(mesh.http, mesh.cfg.agent_urls["concierge-agent"])
            print(f"{card['name']}: signature verified; interface "
                  f"{card['supportedInterfaces'][0]['protocolBinding']} "
                  f"{card['supportedInterfaces'][0]['protocolVersion']}; capabilities "
                  f"{card['capabilities']}")

            async def tk() -> str:
                return tok["access_token"]

            client = A2AClient(mesh.http, card, tk)
            _say("3. A two-part question, streamed (SSE)")
            q = ("Which of my team's expense reports break policy, and who on my team has "
                 "more than 20 days of leave left?")
            print("user:", q)
            async for ev in client.stream(p.user_message(p.text_part(q))):
                if "statusUpdate" in ev:
                    st = ev["statusUpdate"]["status"]
                    text = p.message_text(st.get("message") or {})
                    print(f"  {st['state'].replace('TASK_STATE_', ''):<15} {text}")
                elif "artifactUpdate" in ev:
                    art = ev["artifactUpdate"]["artifact"]
                    print(f"  {'ARTIFACT':<15} {art['name']} "
                          f"(via {art.get('metadata', {}).get('surface', '?')})")

            _say("4. Delegation chain: every hop narrower than the last")
            for e in [e for e in mesh.auth.events if e["event"] == "token_exchange"][:4]:
                print(f"  {' <- '.join(e['chain']):<35} aud={e['audience']:<14} "
                      f"scopes={' '.join(e['scopes'])}")

            _say("5. Approval needs the human (input-required)")
            task = await client.send(p.user_message(p.text_part(
                "Approve the clean expense reports")))
            print(f"  {state_of(task).replace('TASK_STATE_', '')}: {status_text(task)}")
            if state_of(task) == p.INPUT_REQUIRED:
                task = await client.send(p.user_message(p.text_part("approve"),
                                                        task_id=task["id"]))
                print(f"  user: approve\n  {state_of(task).replace('TASK_STATE_', '')}: "
                      f"{status_text(task)}")

            _say("6. An employee asks about pay (not entitled)")
            emp = per["employee"]
            tok2 = await authorization_code_login(
                mesh.http, mesh.cfg.issuer, user=emp,
                scopes=["hr.directory.read", "hr.comp.read", "timeoff.read"])
            print(f"  {name(emp)} asked for hr.comp.read; granted: '{tok2['scope']}'")

            async def tk2() -> str:
                return tok2["access_token"]

            task = await A2AClient(mesh.http, card, tk2).send(p.user_message(p.text_part(
                "Is anyone on my team paid outside their band?")))
            print(f"  {state_of(task).replace('TASK_STATE_', '')}: {status_text(task)}")

            _say("7. PII never reaches the model in the clear")
            memo = next(x["memo"] for r in data["expense_reports"] for x in r["lines"]
                        if x["memo"].startswith("Dinner with") and ", call " in x["memo"])
            pseudo = Pseudonymizer(PIIDetector.for_tenant(data["workers"]))
            masked = pseudo.mask(memo)
            print(f"  memo     : {memo}\n  to model : {masked}")
            ents = pseudo.detector.detect(memo)
            print("  display  : " + ", ".join(partial(e.type, e.text) for e in ents))
            if mesh.llm.sent:
                print(f"  {len(mesh.llm.sent)} prompts were sent to Claude; all pseudonymised")

            _say("8. Audit trail (hash-chained, crypto-shreddable)")
            for e in mesh.audit.entries[-4:]:
                print(f"  #{e['seq']:<3} {e['action']:<22} by {e['principal']} via "
                      f"{' -> '.join(reversed(e['chain'])) or '-'}  subjects="
                      f"{len(e['subjects'])}  {e['detail']}")
            subj = per["employee"]
            print(f"  chain verifies: {mesh.audit.verify()}; DSAR export for {subj}: "
                  f"{len(mesh.audit.export_subject(subj))} access record(s)")
            mesh.audit.erase_subject(subj)
            print(f"  after erasure (key shredded): {len(mesh.audit.export_subject(subj))} "
                  f"linkable record(s); chain still verifies: {mesh.audit.verify()}")
        finally:
            await mesh.aclose()

    asyncio.run(run())
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    import uvicorn

    from workmesh.mesh import build_mesh

    data = _load(Path(a.data))
    names = ["auth", "tenant", "hr-agent", "expense-agent", "concierge-agent"]
    urls = {n: f"http://127.0.0.1:{a.port + i}" for i, n in enumerate(names)}

    async def run() -> None:
        import httpx

        mesh = build_mesh(data, urls=urls, http=httpx.AsyncClient(timeout=30),
                          push_allow_hosts=frozenset({"127.0.0.1", "localhost"}))
        servers = [uvicorn.Server(uvicorn.Config(mesh.apps[n], host="127.0.0.1",
                                                 port=a.port + i, log_level="warning"))
                   for i, n in enumerate(names)]
        for n in names:
            print(f"  {n:<16} {urls[n]}")
        print(f"  personas: {data['personas']}")
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(run())
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="workmesh")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("synth", help="generate the synthetic HR & Finance tenant")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--employees", type=int, default=400)
    s.add_argument("--out", default=str(DEFAULT_DATA))
    for name, help_ in (("eval-pii", "score the PII detector"),
                        ("eval", "score the agents against planted ground truth"),
                        ("testdrive", "scripted end-to-end demo"),
                        ("serve", "run all services on local ports")):
        c = sub.add_parser(name, help=help_)
        c.add_argument("--data", default=str(DEFAULT_DATA))
        if name == "serve":
            c.add_argument("--port", type=int, default=8100)
    a = ap.parse_args(argv)
    return {"synth": cmd_synth, "eval-pii": cmd_eval_pii, "eval": cmd_eval,
            "testdrive": cmd_testdrive, "serve": cmd_serve}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
