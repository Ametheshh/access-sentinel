# Phase 2 environment assessment

Assessment date: 2026-11-28. This assessment did not install software, start Docker, or change host settings.

| Item | Observed state | Deployment consequence |
|---|---|---|
| CPU | Intel x64; 16 logical processors | Meets Wazuh Docker's 4-core minimum. |
| Python | 3.11.9 current shell; Python 3.12 and 3.14 launchers available | Use a dedicated Python 3.12 virtual environment for the existing dashboard; local synthetic ML verification used the already installed Python 3.11 packages. |
| Docker CLI / Compose | Docker Compose 5.4.0 installed; Docker Desktop Linux daemon stopped | No container can be started until Docker Desktop is manually started. |
| WSL2 | Enumeration denied by the host | WSL distribution/version could not be verified. |
| RAM, disk, Windows details | Host management queries denied | Capacity must be confirmed manually before Wazuh deployment. |
| Existing Wazuh | No Wazuh process or standard installation directory observed | No duplicate installation was found. |

## Selected future deployment

Use Wazuh's official Docker **single-node** stack only after confirming capacity. It is the smallest supported manager + indexer + dashboard deployment and avoids installing individual services directly on Windows. Wazuh documents a minimum of 4 CPU cores, 8 GB RAM, and 50 GB free storage for this stack; Docker Desktop on Windows requires WSL2 and the WSL kernel needs `vm.max_map_count=262144`. See the [official Docker deployment guide](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

The current project does not meet the evidence threshold to start that deployment automatically: Docker is stopped, WSL status is unavailable, and RAM/free disk could not be read. Starting Docker, cloning/downloading images, and changing the WSL kernel setting require user approval/manual action.
