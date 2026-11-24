# 0007. Three-level session model

Status: Accepted

## Decision
Three things end independently: the SSO session (`sid`, cookie, idle 30 min, absolute 8 h), the
client session (`client_sessions`: which apps hold a session under a `sid`) and the token
family (`family_id`, refresh rotation chain). Ending a session revokes its refresh families,
writes `deny:sid`, and posts a back-channel logout token to each app that has one. Removing an
app's access ends only that app's family and client session.

## Consequences
"Sign out everywhere", "sign out this device" and "remove this app" are different, precise
operations, and `sid` ties tokens, logs and audit entries together.
