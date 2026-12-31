# rpm 4.19+ creates the group from sysusers.d; this covers older releases.
getent group sniffit >/dev/null || groupadd --system sniffit
