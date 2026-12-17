# Org mapping: roles from your identity provider

An organisation with a few hundred people should not set Atestra permissions by hand. Org mapping reads your directory, gives each person a role from a fixed catalog, and produces the Claude Code managed settings that deliver those roles. People who join, move or leave are handled by your identity provider (IdP), not by an admin editing settings.

```
IdP (Okta, Entra ID, Google...)  --SCIM-->  claude.ai groups  --ranked group configurations-->  Claude Code + Atestra
  department, title, userType                atestra-role-<role>      ATESTRA_ROLE + permission rules
```

## Quick start

```sh
# 1. Copy the example mapping and change the group and department names to your directory's.
cp roles/mapping.example.json my-mapping.json
python3 scripts/orgmap.py validate --mapping my-mapping.json

# 2. Export your directory (SCIM JSON from your IdP, or a CSV with email, department, title, userType, groups, active)
#    and see who gets which role. Fix anything placed by default or flagged for separation of duties.
python3 scripts/orgmap.py plan --mapping my-mapping.json --directory users.csv --review-csv access-review.csv

# 3. Generate one managed-settings configuration per role, plus the catch-all and the ranking.
python3 scripts/orgmap.py settings --mapping my-mapping.json --directory users.csv --out rollout/
#    Follow rollout/ROLLOUT.txt.

# Later: see joiners, movers and leavers between two directory exports (keep it as access-change evidence).
python3 scripts/orgmap.py diff --mapping my-mapping.json --before users-nov.csv --after users-dec.csv
```

`plan` exits with status 1 when it finds a separation-of-duties conflict, so it can gate a CI job or a scheduled check.

## The roles

| Role | For | What changes from the baseline |
| :- | :- | :- |
| `restricted` (default) | Anyone no rule places, including new joiners not yet classified | Every shell command, file change, web call and MCP tool needs a person; no push, publish, cloud or infra |
| `auditor` | Internal audit, compliance, risk, GRC | Read-only: no file changes, commits, pushes or database writes; shell needs a person |
| `contractor` | `userType` Contractor, Vendor, Temp, Consultant | Local coding only: no push, publish, cloud, infra, bulk export or credential reads; network transfers need a person |
| `business` | Sales, marketing, finance, HR, legal, ops, support | No push, publish, cloud or infra; shell, database changes and bulk exports need a person |
| `data` | Data scientists, analysts, data and ML engineers | No `DROP`/`TRUNCATE`; database writes, bulk exports and cloud changes need a person |
| `developer` | Software engineers | No infra or cloud destroy; infra and cloud changes need a person; no `DROP`/`TRUNCATE` |
| `platform` | Platform, SRE, DevOps, IT ops | Infra and cloud changes, including destroy, need a person |
| `security` | Security engineering, incident response | The only role allowed security testing tools (`nmap`, `sqlmap` and so on), each run approved by a person |
| `atestra-admin` | The few people who sign Atestra policy | Developer limits for their own agent; admin power lives in the console |

See any role in full with `python3 scripts/orgmap.py role developer`. The catalog is [roles/catalog.json](../roles/catalog.json).

Three rules hold for every role:

1. **Roles only tighten.** A role adds deny or ask rules on top of the baseline (Atestra's built-in guard, the user's policy and the organisation policy). No role can loosen them, and Atestra never auto-approves. The tests check that every role still denies everything the baseline denies.
2. **Unplaced means least privilege.** Anyone no rule matches gets `default_role` (`restricted` in the example), and `plan` lists them for review.
3. **Unknown fails closed.** If `ATESTRA_ROLE` names a role the catalog doesn't have, or the catalog can't be read, Atestra asks a person about every call.

## How a person gets a role

Mapping rules run top to bottom and the first match wins, like a firewall. Each rule has `when`, a list of conditions; any one condition is enough, and inside a condition every field must match. Fields are case-insensitive regular expressions matched against the whole value (so `Sales` does not match `Sales Engineering`):

| Field | SCIM source (RFC 7643) |
| :- | :- |
| `groups` | `groups[].display`, or Group resources' `members` (any one group matching is enough) |
| `department`, `division`, `costCenter`, `organization`, `employeeType` | Enterprise User extension (`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`) |
| `title`, `userType` | Core User attributes |
| `email` | primary `emails[].value`, else `userName` |

Put the narrowest and most restrictive rules first. The example puts external staff first, so a contractor in the Engineering department gets `contractor`, not `developer`. `plan` reports every other rule a person also matched, so you can see where rules overlap.

Inactive users (`active: false`) get no role and are listed separately, since they should have no Claude access at all.

## How it reaches each machine

**Enterprise plan (recommended).** Claude Code can give each IdP group its own server-managed settings. A member of several groups gets only the highest-ranked group's configuration, and configurations don't merge. So `settings` writes:

- one complete configuration per role (`<role>.json`), each starting from the admin kit's [managed-settings.json](../admin/managed-settings.json), adding the role's Claude Code permission rules and `env.ATESTRA_ROLE`;
- `everyone-else.json` for the catch-all, with the default role;
- `ROLLOUT.txt` with the ranking, most restrictive first, so anyone accidentally left in two role groups gets the tighter one;
- with `--directory`, `atestra-role-<role>.members.csv` member lists for your IdP.

Create one IdP group per role (`atestra-role-<role>`) and fill it with dynamic group rules on department, title and userType (Okta group rules, Entra ID dynamic groups) that mirror your mapping. Then joiners and movers change role within about an hour of the IdP change, and leavers lose access when SCIM deprovisions them.

**Other plans, or MDM-managed fleets.** `settings` also writes `org-policies/<role>.json`: the role's rules plus the admin kit's recommended organisation policy, in the organisation policy format. Deploy the right file to each machine group at the organisation policy path (see [admin/README.md](../admin/README.md)). The file names its role, so receipts record it. If a machine has both an installed role file and an `ATESTRA_ROLE` naming a different role, Atestra asks a person about every call rather than let the environment pick a looser role.

Every decision receipt records the role (`role` in the receipt body), and the role's rules are part of `policy_sha256`, so an auditor can see which role applied to each call.

## What it does not do yet

- **Enforcement strength.** `ATESTRA_ROLE` arrives as an environment variable from managed settings. The Claude Code permission rules in the same configuration are enforced by Claude Code and users cannot override them; Atestra's role rules are pattern checks that run as the same OS user (see [SECURITY.md](../SECURITY.md)).
- **Pushing configurations for you.** You paste the files into claude.ai. The Claude Code Managed Settings API (beta, Primary Owner Admin API key) could automate this; it is not wired up.
- **Two-person approval.** "Needs a person" means the user at the keyboard approves. Approval by a second person, for platform and security work, is on the roadmap with the admin console.
- **Custom roles in the console.** Add or change roles by editing `roles/catalog.json`; every role must stay restrict-only.

## Standards this follows

- **NIST RBAC model (ANSI/INCITS 359)**: users get permissions only through roles; role hierarchy (`inherits`); static separation of duties (`separation_of_duties` in the catalog, checked by `plan`).
- **Least privilege (NIST SP 800-53 AC-6, ISO/IEC 27001 A.5.15 and A.8.2)**: restrict-only roles and a least-privilege default for anyone unplaced.
- **Account lifecycle (NIST SP 800-53 AC-2, ISO/IEC 27001 A.5.16 and A.5.18)**: roles follow IdP attributes through SCIM, `diff` records joiners, movers and leavers, and `--review-csv` is a ready-made periodic access review with a reviewer decision column.
- **SCIM 2.0 (RFC 7643 and 7644)**: standard user, group and Enterprise User attributes, so any SCIM-capable IdP works without custom fields.
- **OWASP Top 10 for Agentic Applications (2026)**: limits each agent's tools and actions to what the person's job needs, against excessive agency and tool misuse.
- **ISO/IEC 42001 A.3.2 (AI roles and responsibilities)** and **EU AI Act Art. 26(2)**: who may do what with the AI system is defined, assigned and recorded in every receipt. This supports evidence for those controls; it does not by itself make an organisation compliant.
