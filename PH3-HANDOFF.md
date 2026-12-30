# Temporary PH-3 branch handoff

This branch is for FEAT-17a serverless development while Windows and Ubuntu are unavailable. macOS is the development host for this interval. The roadmap still places first local publication before PH-3 qualification.

Start by reviewing the contracts and specifying offline fixtures for an existing model. Cover local job ownership through submission, lost acknowledgement, recovery after restart, cancellation, and validated local publication. Use a separate CLI profile and engine data root for this branch. Product integration, live provider work, and GPU qualification follow their existing prerequisites. Keep changes to shared Store, API, and worker contracts in reviewable commits with their dependencies recorded.

The code branch started from `60db35d880c5a70566636648dd3d3934a017e030` on `feat/feat-11a-core-distribution`. The planning branch started from `e655aae6a529c0c8ca624f940188560bd29b6b3f` on the docs repository's `main`. Both PH-3 branches are named `feat/ph3-serverless`.

When Windows and Ubuntu return, resume FEAT-11a in the original `dissect3D` checkout and use its original docs checkout. Qualify and publish the local `0.1.0` candidate under the existing gates. After publication, integrate reviewed PH-3 changes onto the shipped baseline and repeat applicable Store, API, worker, and host checks. Target `0.2.0` for qualified opt-in serverless execution and use `0.1.1` for local-release fixes as needed. Qualify OmniPart and Hunyuan3D-Part separately.

This is a temporary branch note. Remove the README callout and retire this note during integration and keep acceptance and evidence in the owning feature records.
