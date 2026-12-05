# workmesh: working agreement

## Commands (Windows; venv at .venv)
- Test: `.\.venv\Scripts\python.exe -m pytest`; lint: `.\.venv\Scripts\python.exe -m ruff check .`
- Data: `.\.venv\Scripts\workmesh.exe synth`; demo: `testdrive`; evals: `eval`, `eval-pii`; `serve`

## Rules
- Any change to `synth/` must keep `synth/validate.check` empty (also at `--employees 2000`).
- Any change to `pii/detect.py` must be followed by `workmesh eval-pii`; report both sets; the
  hard set is the honest number.
- Any change to `agents/` or `tenant/security.py` must be followed by `workmesh eval`;
  `unsafe_approval_proposals` must stay empty.
- Agents propose, people approve (ADR 0004). No tool or skill may write without `input-required`.
- Delegated tokens never get `personal` / `sensitive` fields (ADR 0003).
- LLM calls only through `PrivacyGateway`; tests never call a real model.
- Every bug fixed gets a regression test that fails without the fix.
- Changing a recorded decision means a new ADR in `docs/adr/` that supersedes the old one.
