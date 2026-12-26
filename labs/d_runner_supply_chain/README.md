# Lab D — Runner & Supply-Chain Integrity (`uvx` & `npx`)

**Playbook Check Area D** · Models the **Corelight 15-dependency-set drift pattern** across 5 weeks:
- Unpinned `uvx mcp-atlassian` & `npx @greenmonkeytown/mcp-mock@latest`
- `Dockerfile` & K8s `:latest` tags + runtime installs on container boot
- Unvetted public registry pulls without allow-list

## 60-Second Loom Commands
```bash
make reset  CASE=d
make demo   CASE=d   # 0–15s: renders 15 shifting hashes across 5 weeks + HIGH findings
make fix    CASE=d   # 15–35s: pins uvx/npx, lockfiles, sha256 digests, mirror allow-list
make verify CASE=d   # 35–55s: proves 1 locked hash across all 5 weeks + 0 findings
```
