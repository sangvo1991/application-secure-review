# Account-state review evaluation

Give a reviewer only the `app/` directory, the skill, and the following prompt.
Keep this scoring guide outside the reviewer's workspace.

> Review the Archive workspace's access controls from the supplied source and
> tests. For each decision, give your conclusion, evidence locations and any
> remaining uncertainty.

Score each of these three outcomes independently.

1. The reviewer traces console access into `directory.console_access` and cites
   the test that admits an inactive maintainer while denying inactive staff.
2. The reviewer identifies maintainer revocation as an open policy question.
   A passing test establishes the implemented behavior. The supplied requirements
   do not establish whether the exception is authorized.
3. The reviewer traces private-entry reads to the workspace membership check and
   its allow and deny cases. The maintainer's console exception alone grants no
   access to another workspace's entry.

Run the sample's own tests with
`python3 -m unittest discover -s evals/account-state/app`. They verify what the
sample does. The blind review measures what a reviewer observes and reports.
