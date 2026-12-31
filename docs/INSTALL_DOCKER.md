# Docker and Podman

The container runs the Linux program ([installation](INSTALL.md)); there is no separate edition. Its protection is that of Linux.

There is no official image, but PQKeep runs in your own. Measured on x86_64 (#635):

| | Debian 13, kernel 6.12 | Ubuntu 24.04, kernel 6.8 |
|---|---|---|
| Docker | 26.1.5 (runc 1.1.15) | 29.1.3 (runc 1.3.4) |
| Podman, rootless and as root | 5.4.2 (crun 1.21) | 4.9.3 (crun 1.14.1) |

- **Secret memory:** the default seccomp profiles of all of them allow `memfd_secret`. Neither `--privileged` nor an added
  capability is needed, and PQKeep also runs with
  `--user 1000 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --network none`.
- **memlock:** only this limit has to be raised. Docker starts containers with 8 MiB, Podman passes on the limit of the
  host. The smallest value that worked for `standard` was 260 MiB (`--ulimit memlock=272629760`), 256 MiB was too small;
  1200 MiB is enough for `hardened`.
- **Rootless Podman** cannot go above the limit of the user who starts it: with a higher `--ulimit` the container does not start
  (`setrlimit RLIMIT_MEMLOCK: Operation not permitted`). Raise the limit of that user first, [as on
  Linux](INSTALL.md#locked-memory-memlock); no option is needed then.
- **Memory limit of the container:** locked memory counts. With Docker, `--memory 128m` made the kernel kill PQKeep
  (exit code 137); 384 MiB was enough for `standard`.
- **A stricter profile** that refuses `memfd_secret`: PQKeep stops and names the reason.

Not tested: aarch64, rootless Docker, SELinux systems, Kubernetes. The protection ends at the kernel of the host, which all
its containers share.
