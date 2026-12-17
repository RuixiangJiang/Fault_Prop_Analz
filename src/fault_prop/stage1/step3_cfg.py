"""Step 3 - control-flow graph of the snippet.

Blocks are maximal straight-line runs. A block ends after any instruction with
more than one successor or a non-fallthrough successor, and a new block starts at
every branch target inside the snippet and after every gap (literal pool).

EXIT (= -1) stands for "leaves the snippet": a return to the snippet's caller,
branches to addresses outside the snippet, and falling off the end.

Indirect transfers are resolved by the dataflow (step 5 rebuilds the CFG):
  * constant target(s) (adr; orr #1; bx r3, also one of a few constants after a
    join) -> edges to them
  * RETURN (bx lr, pop {pc}) of the snippet's own lr -> EXIT
  * RETURN with any other unknown target -> after any call that may go into the
    snippet (bl helper, or blx r3 with a possibly internal target), or EXIT
  * BRANCHIND (bx r3, mov pc, ldr pc) with an unknown target -> any instruction
    of the snippet, or EXIT
  * a target the fault may corrupt (bx r3 after a corrupted adr, a faulted bx) ->
    additionally any instruction of the snippet, or EXIT: these are fault-induced
    edges, so code that only the faulty run can reach is analysed as well
Calls whose target is inside the snippet (bl helper) are edges into the callee
(and to the next instruction if the call is conditional, bleq inside an IT);
the callee's return comes back through its resolved bx lr. Other calls are
summarised by the AAPCS rule in step 4.

Entry points: the first instruction, every symbol in objdump input that no branch
inside the snippet targets (a targeted symbol is a loop/join label), and any
address passed with --entry. Labels in plain-assembly input are never entries.
Code not reachable from an entry is not analysed (a fault there affects nothing).
With exclusive_entries (build's argument, for a later stage that analyses one
function), the --entry addresses are the only entries.

Also computed:
    cyclic       blocks that lie on a loop (strongly connected, or self-loop);
                 used to decide when a memory location denotes a single address
    postdoms     post-dominator sets, with EXIT as the root
    region(b)    blocks control-dependent on the decision that ends block b:
                 everything reachable from b's successors before reaching b's
                 immediate post-dominator (the reconvergence point)
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .step2_lift import Lifted

EXIT = -1


@dataclass
class CFG:
    lifted: list[Lifted]
    blocks: list[list[int]] = field(default_factory=list)   # instruction indices
    block_of: dict[int, int] = field(default_factory=dict)  # insn idx -> block id
    succ: dict[int, list[int]] = field(default_factory=dict)
    pred: dict[int, list[int]] = field(default_factory=dict)
    cyclic: set[int] = field(default_factory=set)
    entry_blocks: list[int] = field(default_factory=list)
    internal_calls: frozenset = frozenset()     # addresses of calls into the snippet
    mixed_calls: frozenset = frozenset()        # indirect calls that may go inside or outside
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ build
    @classmethod
    def build(cls, lifted: list[Lifted],
              resolved: dict[int, tuple[frozenset, bool, bool, bool]] | None = None,
              entry_addrs: tuple[int, ...] = (), exclusive_entries: bool = False) -> "CFG":
        """resolved: {insn idx: (constant targets, unknown?, returns-to-caller?,
        corrupted?)} for indirect jumps and indirect calls, as found by the dataflow.
        Entries (where lr holds the caller's return address): the first instruction,
        function symbols and entry_addrs; with exclusive_entries, entry_addrs only
        (the function a later stage analyses, entered nowhere else)."""
        g = cls(lifted)
        idx_of = {L.insn.addr: k for k, L in enumerate(lifted)}
        n = len(lifted)
        resolved = resolved or {}
        all_addrs = [L.insn.addr for L in lifted]

        # calls whose callee is inside the snippet
        internal: set[int] = set()
        for k, L in enumerate(lifted):
            if L.kind == "call" and L.targets and L.targets[0] in idx_of:
                internal.add(k)
            elif L.kind == "callind" and k in resolved:
                t, unknown, _, corrupt = resolved[k]
                if t and not unknown and not corrupt and all(x in idx_of for x in t):
                    internal.add(k)
        g.internal_calls = frozenset(lifted[k].insn.addr for k in internal)
        # blx r3 with an unknown, corrupted, or partly internal target: the callee may
        # be code of the snippet (no AAPCS clobber) or outside it (clobber)
        g.mixed_calls = frozenset(
            lifted[k].insn.addr for k, (t, unknown, _, corrupt) in resolved.items()
            if lifted[k].kind == "callind" and k not in internal
            and (unknown or corrupt or any(x in idx_of for x in t)))
        # where a callee of the snippet can return to: after every call that may go
        # into the snippet (bl helper, and blx r3 whose target may be inside)
        mixed = {k for k, L in enumerate(lifted) if L.insn.addr in g.mixed_calls}
        return_sites = sorted({lifted[k].insn.end for k in internal | mixed
                               if lifted[k].insn.end in idx_of})

        def succs_of0(k):
            L = lifted[k]
            fall = [L.insn.end] if L.conditional else []
            if L.kind == "call":
                return list(dict.fromkeys([L.targets[0]] + fall)) if k in internal else L.succs
            if L.kind == "callind":
                if k not in resolved:
                    return L.succs
                t, unknown, _, corrupt = resolved[k]
                inside = sorted(x for x in t if x in idx_of)
                external = unknown or corrupt or len(inside) < len(t)
                return list(dict.fromkeys(inside + ([L.insn.end] if external else [])
                                          + (all_addrs if unknown or corrupt else []) + fall))
            if L.indirect and k in resolved:
                t, unknown, caller, corrupt = resolved[k]
                out = sorted(x for x in t if x in idx_of)
                if caller or len(out) < len(t):
                    out.append(None)
                if unknown:
                    out += (return_sites if L.kind == "return" else all_addrs) + [None]
                if corrupt:
                    out += all_addrs + [None]
                return list(dict.fromkeys(out + fall))
            return L.succs

        def succs_of(k):
            out = succs_of0(k)
            # a fault that corrupts pc at any instruction (--model regs --regs pc)
            if k in resolved and resolved[k][3] and not (lifted[k].indirect
                                                         or lifted[k].kind == "callind"):
                out = list(dict.fromkeys(out + all_addrs + [None]))
            return out

        def target_idx(addr):
            if addr is None:
                return None
            k = idx_of.get(addr)
            if k is None:
                inside = any(L.insn.addr < addr < L.insn.end for L in lifted)
                if inside:
                    g.warnings.append(f"branch target {addr:#x} is inside an instruction")
            return k

        leaders = {0}
        for k, L in enumerate(lifted):
            if k + 1 < n and lifted[k + 1].insn.addr != L.insn.end:
                leaders.add(k + 1)                       # gap
            if succs_of(k) != [L.insn.end] and k + 1 < n:
                leaders.add(k + 1)                       # after any control transfer
            for a in succs_of(k):
                t = target_idx(a)
                if t is not None and a != L.insn.end:
                    leaders.add(t)                       # branch target

        # function symbols in objdump input are entries, unless a branch inside the
        # snippet jumps there (then it is a loop/join label of hand-written assembly)
        branch_targets = {t for L in lifted if L.kind in ("branch", "cbranch") for t in L.targets}
        if exclusive_entries:
            if not entry_addrs:
                raise ValueError("exclusive_entries needs entry addresses")
            entry_idx = set()
        else:
            entry_idx = {0}
            entry_idx |= {k for k in range(1, n) if lifted[k].insn.func is not None
                          and lifted[k].insn.func != lifted[k - 1].insn.func
                          and lifted[k].insn.addr not in branch_targets}
        for a in entry_addrs:
            if a & ~1 in idx_of:
                entry_idx.add(idx_of[a & ~1])
            else:
                g.warnings.append(f"--entry {a:#x} is not an instruction address")
        leaders |= entry_idx

        cur: list[int] = []
        for k in range(n):
            if k in leaders and cur:
                g.blocks.append(cur)
                cur = []
            cur.append(k)
        if cur:
            g.blocks.append(cur)
        for b, blk in enumerate(g.blocks):
            for k in blk:
                g.block_of[k] = b

        g.entry_blocks = sorted({g.block_of[k] for k in entry_idx})
        for b, blk in enumerate(g.blocks):
            last = lifted[blk[-1]]
            outs: list[int] = []
            for a in succs_of(blk[-1]):
                t = target_idx(a)
                if t is None:
                    if a is not None and a == last.insn.end and blk[-1] + 1 < n:
                        g.warnings.append(f"{last.insn.addr:#x} falls through into a gap")
                    outs.append(EXIT)
                else:
                    outs.append(g.block_of[t])
            g.succ[b] = list(dict.fromkeys(outs))
        g.pred = {b: [] for b in range(len(g.blocks))}
        for b, ss in g.succ.items():
            for s in ss:
                if s != EXIT:
                    g.pred[s].append(b)
        g.cyclic = g.find_cyclic()
        return g

    # ------------------------------------------------------------------ loops
    def find_cyclic(self, succ: dict[int, list[int]] | None = None) -> set[int]:
        """Blocks on a cycle of `succ` (default: the CFG; step 5 passes the graph
        with fault-induced edges, e.g. a skipped branch that falls into a loop)."""
        succ = succ if succ is not None else self.succ
        index, low, onstack, stack, out = {}, {}, set(), [], set()
        counter = [0]

        def strong(v):                       # iterative Tarjan would be nicer; snippets are small
            index[v] = low[v] = counter[0]
            counter[0] += 1
            stack.append(v)
            onstack.add(v)
            for w in succ[v]:
                if w == EXIT:
                    continue
                if w not in index:
                    strong(w)
                    low[v] = min(low[v], low[w])
                elif w in onstack:
                    low[v] = min(low[v], index[w])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    onstack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1 or v in succ[v]:
                    out.update(comp)

        import sys
        sys.setrecursionlimit(max(10000, 4 * len(self.blocks)))
        for v in range(len(self.blocks)):
            if v not in index:
                strong(v)
        return out

    # ------------------------------------------------------------------ post-dominators
    def postdoms(self, extra: dict[int, list[int]] | None = None) -> dict[int, set[int]]:
        succ = {b: list(s) for b, s in self.succ.items()}
        for b, more in (extra or {}).items():
            succ[b] = list(dict.fromkeys(succ[b] + more))
        nodes = list(range(len(self.blocks)))
        # blocks that cannot reach EXIT (infinite loops) get a virtual edge to EXIT
        reach = {EXIT}
        changed = True
        while changed:
            changed = False
            for b in nodes:
                if b not in reach and any(s in reach for s in succ[b]):
                    reach.add(b)
                    changed = True
        for b in nodes:
            if b not in reach:
                succ[b] = succ[b] + [EXIT]
        allset = set(nodes) | {EXIT}
        pd = {b: set(allset) for b in nodes}
        pd[EXIT] = {EXIT}
        changed = True
        while changed:
            changed = False
            for b in reversed(nodes):
                new = set.intersection(*(pd[s] for s in succ[b])) | {b}
                if new != pd[b]:
                    pd[b] = new
                    changed = True
        self._succ_aug = succ
        return pd

    @staticmethod
    def ipdom(pd: dict[int, set[int]], b: int) -> int:
        strict = pd[b] - {b}
        for d in strict:
            if pd[d] == strict:
                return d
        return EXIT

    def region(self, b: int, extra_succs: list[int] | None = None) -> set[int]:
        """Blocks whose execution depends on the decision at the end of block b."""
        extra = {b: extra_succs} if extra_succs else None
        pd = self.postdoms(extra)
        succ = self._succ_aug
        ip = self.ipdom(pd, b)
        seen: set[int] = set()
        stack = [s for s in succ[b] if s not in (ip, EXIT)]
        while stack:
            x = stack.pop()
            if x in seen or x == ip or x == EXIT:
                continue
            seen.add(x)
            stack.extend(succ[x])
        return seen

    # ------------------------------------------------------------------ helpers
    def entries(self) -> list[int]:
        return list(self.entry_blocks)

    def reachable(self, succ: dict[int, list[int]] | None = None) -> set[int]:
        succ = succ if succ is not None else self.succ
        seen, stack = set(), list(self.entry_blocks)
        while stack:
            b = stack.pop()
            if b in seen or b == EXIT:
                continue
            seen.add(b)
            stack.extend(succ[b])
        return seen

    def rpo(self) -> list[int]:
        seen, order = set(), []

        def dfs(v):
            seen.add(v)
            for w in self.succ[v]:
                if w != EXIT and w not in seen:
                    dfs(w)
            order.append(v)

        for e in self.entries():
            if e not in seen:
                dfs(e)
        for b in range(len(self.blocks)):
            if b not in seen:
                dfs(b)
        return list(reversed(order))
