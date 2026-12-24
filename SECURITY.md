# Security policy

skillk9 reads untrusted skills, so bugs that let a skill escape the audit matter:
a zip or git source writing outside its temporary folder, anything that runs code from
a skill, the web UI being reachable or drivable from another website, or a way to hide
a dangerous pattern from every check.

Please report these privately through GitHub's **Report a vulnerability** button on the
repository's Security tab, not in a public issue. Include a minimal sample skill.

A skill that slips past a pattern check is usually a normal issue: open one, with hosts
rewritten to `example.invalid`.
