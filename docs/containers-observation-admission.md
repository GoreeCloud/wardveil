# Containers observation security decision (development contract)

Tracks Wardveil #1 and Containers #6/#226. This is a narrow
transport-free policy boundary, not a new enforcement service.
Existing scanner, events and status APIs are untouched.

A future trusted gateway must establish exact tenant, actor, login
session, host, native resource, request, read action and expiry. The
Wardveil gate accepts only a current independently sourced assessment
bound to that whole request: versioned policy, positive revision,
fresh observation (maximum five seconds), bounded validity, explicit
allow, verified peer, verified private transport, no active security
hold and within-policy abuse disposition. Unknown, missing, expired,
future, malformed, mismatched, unavailable and denied evidence refuses
with a minimized error. No health response or clean scan can stand in
for this evidence. Mutation and arbitrary targets cannot be admitted by
the fixed action. The gate calls its source each time; no cached allow.

A trusted source implementation must independently verify peer identity,
transport security, applicable current policy, threat holds, rate/abuse
state and revision/revocation. No such source is implemented here.
The input and returned assessment structs are not proof of trust.
A cooperative one-second context is not a hard timeout for an
uncooperative provider. Recheck before disclosure; atomic revocation
fencing, service authorization, real provider data and bounded worker
isolation require separate qualification. Identity, Mesh, GoreeShield
and the workload owner retain their own decision authority.
No deployment, listener, new dependency, enforcement mutation or
production authority is introduced.

Two focused Go tests passed offline on the laptop using the previously
reviewed toolchain, covering 18 malformed/mismatched assessment
mutations, missing source, renewed denial, action, expiry and cancellation.
Hosted full suite and independent real-service security acceptance
remain required. No production data was used.
