# Security Policy

## Supported target

Security reports are accepted only for the tested PS202 Android 4.4.2 and MT6572 workflow described in the main README.

## Reporting a vulnerability

Open a private GitHub security advisory and include:

- the toolkit commit;
- operating system;
- ADB device properties;
- the exact action used;
- the operation log with personal paths removed;
- whether the device rebooted successfully.

Do not publish undisclosed arbitrary-code-execution details against other devices through this repository.

## Important security limitation

The installed `su` binary does not provide per-application authorization. Any local process able to execute it may obtain UID 0. This is an intentional limitation of the current dedicated-console implementation.
