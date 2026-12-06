# kmra rule catalog

Generated from `kmra rules -o json`. Run `kmra explain <rule-id>` for the same details in your terminal.

Silence a rule on one resource with the annotation `kmra.io/ignore: "KS-003,KS-008"` (or `all`).

| Rule | Name | Severity | Category | Benchmark |
|---|---|---|---|---|
| [KS-001](#ks-001) | Privileged Container Execution | CRITICAL | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.1 |
| [KS-002](#ks-002) | Container Running as Root | HIGH | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.6 |
| [KS-003](#ks-003) | Use of Mutable Image Tag | MEDIUM | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.10 |
| [KS-004](#ks-004) | Host Namespace Sharing | HIGH | Network Security | CIS Kubernetes Benchmark v1.23 - 5.2.2 |
| [KS-005](#ks-005) | HostPath Volume Mount | HIGH | Storage Security | CIS Kubernetes Benchmark v1.23 - 5.2.3 |
| [KS-006](#ks-006) | Dangerous Linux Capabilities | HIGH | Access Control | CIS Kubernetes Benchmark v1.23 - 5.2.7 |
| [KS-007](#ks-007) | Missing Health Probes | MEDIUM | Resource Management | N/A - K8s Resilience Best Practice |
| [KS-008](#ks-008) | Missing Resource Limits and Requests | MEDIUM | Resource Management | CIS Kubernetes Benchmark v1.23 - 5.2.13 |
| [KS-009](#ks-009) | Writable Root Filesystem | MEDIUM | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.8 |
| [KS-010](#ks-010) | Allow Privilege Escalation Enabled | HIGH | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.5 |
| [KS-011](#ks-011) | Missing Security Context Definition | MEDIUM | Workload Security | CIS Kubernetes Benchmark v1.23 - 5.2.4 |
| [KS-012](#ks-012) | Service Account Token Auto-Mounted | MEDIUM | Access Control | CIS Kubernetes Benchmark v1.8 - 5.1.6 |
| [KS-013](#ks-013) | Container Binds Host Port | MEDIUM | Network Security | CIS Kubernetes Benchmark v1.8 - 5.2.13 |
| [KS-014](#ks-014) | Workload In Default Namespace | LOW | Resource Management | CIS Kubernetes Benchmark v1.8 - 5.7.4 |
| [KS-015](#ks-015) | Missing Seccomp Profile | MEDIUM | Workload Security | CIS Kubernetes Benchmark v1.8 - 5.7.2 |
| [KS-016](#ks-016) | Plain-Text Secret In Environment | HIGH | Access Control | CIS Kubernetes Benchmark v1.8 - 5.4.1 |
| [KS-017](#ks-017) | Capabilities Not Dropped | LOW | Workload Security | CIS Kubernetes Benchmark v1.8 - 5.2.9 |
| [KS-018](#ks-018) | Service Exposed Outside Cluster | LOW | Network Security | N/A - Kubernetes network hardening guidance |
| [KS-019](#ks-019) | Default Service Account Used | LOW | Access Control | CIS Kubernetes Benchmark v1.8 - 5.1.5 |
| [KS-020](#ks-020) | Wildcard In RBAC Role | HIGH | Access Control | CIS Kubernetes Benchmark v1.8 - 5.1.3 |
| [KS-021](#ks-021) | Unsafe Sysctl Configured | HIGH | Workload Security | N/A - Pod Security Standards (Baseline) |
| [KS-022](#ks-022) | Unmasked /proc Mount | HIGH | Workload Security | N/A - Pod Security Standards (Baseline) |
| [KS-023](#ks-023) | RBAC Grants Secret Access | HIGH | Access Control | CIS Kubernetes Benchmark v1.8 - 5.1.2 |
| [KS-024](#ks-024) | Ingress Without TLS | MEDIUM | Network Security | N/A - Kubernetes network hardening guidance |
| [KS-025](#ks-025) | Shared Process Namespace | MEDIUM | Workload Security | N/A - Kubernetes workload hardening guidance |
| [KS-026](#ks-026) | cluster-admin Role Bound | CRITICAL | Access Control | CIS Kubernetes Benchmark v1.8 - 5.1.1 |
| [KS-027](#ks-027) | Custom SELinux Options | MEDIUM | Workload Security | N/A - Pod Security Standards (Baseline) |

## KS-001

**Privileged Container Execution** · CRITICAL · Workload Security

Containers running as privileged gain all root capabilities and host device access.

**Fix:** Set `securityContext.privileged: false` on container security contexts.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.1 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-002

**Container Running as Root** · HIGH · Workload Security

Containers should run with non-root user privileges to restrict potential breakout impact.

**Fix:** Set `securityContext.runAsNonRoot: true` and specify a non-zero UID in `runAsUser`.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.6 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-003

**Use of Mutable Image Tag** · MEDIUM · Workload Security

Using ':latest' image tags can lead to non-deterministic deployments and untracked container updates.

**Fix:** Use explicit immutable image tags or SHA256 digest pins (e.g., `image: myapp:v1.2.3` or `@sha256:...`).

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.10 · [reference](https://kubernetes.io/docs/concepts/configuration/overview/#container-images)

## KS-004

**Host Namespace Sharing** · HIGH · Network Security

Sharing hostNetwork, hostPID, or hostIPC exposes host processes, network traffic, and shared memory to container breakouts.

**Fix:** Set `hostNetwork: false`, `hostPID: false`, and `hostIPC: false` in the pod spec.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.2 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline)

## KS-005

**HostPath Volume Mount** · HIGH · Storage Security

HostPath volumes expose underlying node file systems directly to containers.

**Fix:** Replace `hostPath` volumes with `emptyDir`, `persistentVolumeClaim`, or secret/configMap volumes.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.3 · [reference](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath)

## KS-006

**Dangerous Linux Capabilities** · HIGH · Access Control

Granting dangerous capabilities (e.g., CAP_SYS_ADMIN, CAP_NET_ADMIN) increases vulnerability risk.

**Fix:** Drop all capabilities (`capabilities.drop: ['ALL']`) and add back only strictly necessary ones.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.7 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-007

**Missing Health Probes** · MEDIUM · Resource Management

Containers lacking liveness and readiness probes cannot automatically heal or stop serving bad traffic.

**Fix:** Define both `livenessProbe` and `readinessProbe` in the container spec.

**Benchmark:** N/A - K8s Resilience Best Practice · [reference](https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/)

## KS-008

**Missing Resource Limits and Requests** · MEDIUM · Resource Management

Unconstrained containers can cause node resource starvation (OOMKilled) or Denial of Service.

**Fix:** Define explicit `resources.requests` and `resources.limits` for both CPU and memory.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.13 · [reference](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)

## KS-009

**Writable Root Filesystem** · MEDIUM · Workload Security

A writable root filesystem allows attackers to persist malware or modify system binaries if compromised.

**Fix:** Set `securityContext.readOnlyRootFilesystem: true` and mount ephemeral volumes for temp writes.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.8 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-010

**Allow Privilege Escalation Enabled** · HIGH · Workload Security

Allowing privilege escalation permits child processes to gain more privileges than their parent process.

**Fix:** Set `securityContext.allowPrivilegeEscalation: false` on all container security contexts.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.5 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-011

**Missing Security Context Definition** · MEDIUM · Workload Security

Omitting securityContext definitions defaults workloads to unconstrained cluster defaults.

**Fix:** Define explicit `securityContext` settings at both the pod and container specifications.

**Benchmark:** CIS Kubernetes Benchmark v1.23 - 5.2.4 · [reference](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)

## KS-012

**Service Account Token Auto-Mounted** · MEDIUM · Access Control

Pods mount a service account API token by default, which an attacker can use against the API server after a compromise.

**Fix:** Set `automountServiceAccountToken: false` on the pod spec (or the ServiceAccount) unless the workload calls the Kubernetes API.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.1.6 · [reference](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#opt-out-of-api-credential-automounting)

## KS-013

**Container Binds Host Port** · MEDIUM · Network Security

HostPorts tie a pod to a node port, bypass Service-level controls and widen the node's network attack surface.

**Fix:** Remove `hostPort` from container ports and expose the workload through a Service instead.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.2.13 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline)

## KS-014

**Workload In Default Namespace** · LOW · Resource Management

Workloads in the default namespace share one policy boundary, which makes RBAC, NetworkPolicy and quota isolation harder.

**Fix:** Set `metadata.namespace` to a dedicated namespace for the application.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.7.4 · [reference](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/)

## KS-015

**Missing Seccomp Profile** · MEDIUM · Workload Security

Without a seccomp profile a container can call every Linux syscall, including ones used in kernel exploits.

**Fix:** Set `securityContext.seccompProfile.type: RuntimeDefault` on the pod or each container.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.7.2 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-016

**Plain-Text Secret In Environment** · HIGH · Access Control

Credentials written as literal env values end up in Git, in `kubectl describe` output and in crash dumps.

**Fix:** Store the value in a Secret and reference it with `valueFrom.secretKeyRef`, or mount it as a file.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.4.1 · [reference](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-environment-variables)

## KS-017

**Capabilities Not Dropped** · LOW · Workload Security

Containers keep the runtime's default Linux capabilities (such as NET_RAW) unless they drop ALL explicitly.

**Fix:** Add `securityContext.capabilities.drop: ["ALL"]` and add back only the capabilities the app needs.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.2.9 · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

## KS-018

**Service Exposed Outside Cluster** · LOW · Network Security

NodePort and unrestricted LoadBalancer Services expose workloads beyond the cluster network.

**Fix:** Use ClusterIP behind an Ingress, or set `loadBalancerSourceRanges` to the client CIDRs that need access.

**Benchmark:** N/A - Kubernetes network hardening guidance · [reference](https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types)

## KS-019

**Default Service Account Used** · LOW · Access Control

Pods that share the namespace's default service account inherit every permission granted to it.

**Fix:** Create a dedicated ServiceAccount per workload and set `serviceAccountName`.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.1.5 · [reference](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)

## KS-020

**Wildcard In RBAC Role** · HIGH · Access Control

A `*` in apiGroups, resources or verbs grants every current and future permission in that scope.

**Fix:** Replace wildcards with the exact apiGroups, resources and verbs the subject needs.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.1.3 · [reference](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#least-privilege)

## KS-021

**Unsafe Sysctl Configured** · HIGH · Workload Security

Sysctls outside the Kubernetes safe set can change kernel behaviour for every pod on the node.

**Fix:** Remove sysctls that are not in the Pod Security Standards safe list from `securityContext.sysctls`.

**Benchmark:** N/A - Pod Security Standards (Baseline) · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline)

## KS-022

**Unmasked /proc Mount** · HIGH · Workload Security

procMount: Unmasked exposes host kernel interfaces under /proc that are normally hidden from containers.

**Fix:** Remove `securityContext.procMount` or set it to `Default`.

**Benchmark:** N/A - Pod Security Standards (Baseline) · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline)

## KS-023

**RBAC Grants Secret Access** · HIGH · Access Control

Reading Secrets usually means reading credentials, so get, list or watch on secrets should be rare and reviewed.

**Fix:** Limit secret access to the named Secrets the subject needs with `resourceNames`, or remove it.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.1.2 · [reference](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets)

## KS-024

**Ingress Without TLS** · MEDIUM · Network Security

An Ingress with no tls section serves plain HTTP, so credentials and session cookies travel unencrypted.

**Fix:** Add a `spec.tls` entry with the hosts and a TLS Secret (for example issued by cert-manager).

**Benchmark:** N/A - Kubernetes network hardening guidance · [reference](https://kubernetes.io/docs/concepts/services-networking/ingress/#tls)

## KS-025

**Shared Process Namespace** · MEDIUM · Workload Security

With shareProcessNamespace every container in the pod can see and signal the others' processes and read their /proc entries.

**Fix:** Remove `shareProcessNamespace: true` unless a debugging sidecar strictly needs it.

**Benchmark:** N/A - Kubernetes workload hardening guidance · [reference](https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/)

## KS-026

**cluster-admin Role Bound** · CRITICAL · Access Control

Binding cluster-admin gives the subject unrestricted control over every resource in the cluster.

**Fix:** Bind a narrower Role or ClusterRole that grants only the permissions the subject needs.

**Benchmark:** CIS Kubernetes Benchmark v1.8 - 5.1.1 · [reference](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles)

## KS-027

**Custom SELinux Options** · MEDIUM · Workload Security

Setting a custom SELinux type, user or role can lift the confinement the container runtime applies by default.

**Fix:** Remove `seLinuxOptions.user` and `role`, and use only container_t, container_init_t, container_kvm_t or container_engine_t as type.

**Benchmark:** N/A - Pod Security Standards (Baseline) · [reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline)
