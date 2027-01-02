### None
- リリース前の main だけにあった後退の修正。`core.workspace` が、`$(…)` や `file:///…` のように読めない相対パスを
  workspace の中とみなしていた。v0.7.2 は deny する。
