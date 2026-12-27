# Private workstation and portable exercises

## Test from a separate device

Download [device_exercise.py](../scripts/device_exercise.py) using GitHub's
**Download raw file** button. Copy only this one file to a trusted device
with Python 3.12 or newer. It uses the standard library. No repository
checkout, credentials, model subscription or administrator privileges
are required on that device.

For an already approved private LAN listener, replace the example address
with your host's private IPv4 address. Python on Windows can use `py`
in place of `python3`.

```bash
python3 device_exercise.py --lan 192.168.50.20
python3 device_exercise.py --lan 192.168.50.20 --scenario incident
```

Filter the owner dashboard by the printed random run tag. This is a label
for matching test events. It carries no identity guarantee. The script
does not follow redirects, save received files or print the synthetic
credential. Use only a lab decoy you control. The optional credential and
incident exercises create real observations and alerts within that lab.

| Scenario | Synthetic actions |
| --- | --- |
| baseline (default) | Three REST requests and three MCP requests, including an attachment |
| browse | Home, project listing and onboarding page |
| discovery | Read the documented OpenAPI and project listings |
| agent | Scripted MCP tool discovery, search and read |
| collection | Download the access review and preview two more attachments |
| handoff | Open the survey brief and drawing index, then reconnect with a second User-Agent for the distribution review |
| campaign | Simulate three client profiles sharing project references across five REST requests |
| returning | Reconnect and repeat MCP discovery under the same run tag |
| credential | Request a short-lived synthetic export credential |
| incident | Follow the file link, then issue and reuse a synthetic credential for a level 5 replay |
| relay | Three scripted MCP clients pass a document revision and then a synthetic credential across sessions. A successful replay creates a real lab reuse alert. |

All scenarios are scripted. The returning exercise demonstrates reconnection.
Whether sessions split depends on the transport evidence. For an idle-window
test, revisit from the same browser after 30 minutes. Level 5 only simulates
isolation in the private dashboard. See [local observation desk](LOCAL_CONSOLE.md)
for SSH and local socket exercises.

## Prepare a fresh Linux workstation

Use an isolated Linux workstation with Git, uv, Docker Engine, Compose v2
with support for !override and !reset, and a private user account. Run from
the trusted checkout. Keep the checkout in place for the launcher and MCP.

```bash
uv sync --frozen
python3 -I scripts/workstation.py prepare
python3 -I scripts/workstation.py start
python3 -I scripts/workstation.py status
python3 -I scripts/workstation.py dashboard
```

You can also use `uv run --frozen decoyloom workstation status` and the
other workstation subcommands from this checkout. For compatibility, tools
use an existing `~/.local/share/north-quay` directory if the new workstation
directory is absent. Leave the existing directory in place. Creating both
directories selects the new one. Credentials are never copied between them.

Preparation builds a local image, generates distinct random credentials,
and writes the [workstation override](../examples/compose.workstation.yaml)
and owner MCP template with local paths under `~/.local/share/decoyloom/workstation`.
It refuses to overwrite an existing setup. The owner MCP JSON refers to a
local read-token file. Keep both private. Jev is disabled by default.
Starting the stack publishes only loopback ports 8080 and 8081. The dashboard
opens on a separate temporary loopback port. Use Ctrl+C to stop the dashboard.

Use `python3 -I scripts/workstation.py` followed by one of these commands.

| Command | Operation |
| --- | --- |
| summary / activity | Aggregate counts or the 20 most recent events |
| resources / backup | Storage and container statistics or a verified local database backup |
| investigate | Run the temporary loopback socket exercise on port 18080 |
| lab /absolute/path/to/python | Run the offline exercise with a trusted planner interpreter and cached model |
| jev-on / jev-off | Toggle optional post-session review with a budget of one per hour. The first enable prompts privately if the key is missing |
| vlan-on eth0 192.168.50.20/24 | Start the private decoy listener for an explicitly approved local interface and subnet |
| extreme-on eth0 192.168.50.20/24 | Start the passive observer for that same network with a systemd user unit |
| extreme-off / vlan-off | Stop the observer or stop both the observer and LAN listener |
| stop | Stop the workstation stack and optional listeners managed by the launcher |

Replace the example interface and address before use. Verify network
isolation and read [private subnet requirements](LOCAL_CONSOLE.md#approved-private-subnet-exercise)
before enabling LAN access. No public deployment is part of this setup.
The separate foreground dashboard and socket exercise processes must be
closed in their own terminals.
