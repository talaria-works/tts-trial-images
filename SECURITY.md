# Security

Report a vulnerability or a leak (a secret, a personal path or any private data in this repository, its history or one of
its images) privately, through GitHub's "Report a vulnerability" form on this repository's Security tab. Please don't open a
public issue for it.

What this repository promises, and checks on every pull request and every image:

- No secrets or private data: the pre-commit and pre-push hooks scan what is about to be committed and pushed (gitleaks
  and `tools/scan.py`); CI scans the tree, every commit, and each image's every layer, config and history before it is
  pushed. Findings never print the text they found.
- No model weights in any image: each image downloads its weights from the official source when it starts, and the
  image scan refuses a weights file.
- Every action pinned by commit, every base image by digest, every upstream source by commit (`tools/tags.py` refuses
  anything else).
