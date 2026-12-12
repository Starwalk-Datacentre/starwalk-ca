//! A unified diff (`diff -u`), for `--dry-run`: the registry change a command
//! would make, as the Bash version shows it with `diff -u` of `jq -S` output.
//!
//! An independent implementation (StarWalk CA is Apache-2.0): Myers' O(ND)
//! algorithm with the linear-space middle-snake split (Myers 1986). As GNU diff
//! does, the identical head and tail are matched first and only three lines of
//! each stay in the region that is compared; then each run of changes is slid
//! to a canonical place — as far down as the equal lines allow, or back up to
//! where it lines up with a change in the other file. tests/rust/diff-vs-gnu.py
//! compares the output with GNU diff.

use std::fmt::Write as _;

/// Change flags with checked access.
struct Flags(Vec<bool>);

impl Flags {
    fn get(&self, i: usize) -> bool {
        self.0.get(i).copied().unwrap_or(false)
    }
    fn set(&mut self, i: usize, v: bool) {
        if let Some(f) = self.0.get_mut(i) {
            *f = v;
        }
    }
    fn set_range(&mut self, from: usize, to: usize) {
        for i in from..to {
            self.set(i, true);
        }
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// A Myers V array indexed by diagonal.
struct V {
    v: Vec<isize>,
    off: isize,
}

impl V {
    fn new(off: isize) -> Self {
        Self {
            v: vec![0; usize::try_from(2 * off + 1).unwrap_or(0)],
            off,
        }
    }
    fn at(&self, k: isize) -> isize {
        usize::try_from(k + self.off)
            .ok()
            .and_then(|i| self.v.get(i))
            .copied()
            .unwrap_or(0)
    }
    fn put(&mut self, k: isize, x: isize) {
        if let Some(s) = usize::try_from(k + self.off)
            .ok()
            .and_then(|i| self.v.get_mut(i))
        {
            *s = x;
        }
    }
}

fn to_isize(u: usize) -> isize {
    isize::try_from(u).unwrap_or(isize::MAX)
}

fn to_usize(i: isize) -> usize {
    usize::try_from(i).unwrap_or(0)
}

struct Ctx<'a> {
    a: &'a [&'a str],
    b: &'a [&'a str],
    ca: Flags,
    cb: Flags,
}

impl Ctx<'_> {
    fn eq(&self, x: usize, y: usize) -> bool {
        self.a.get(x) == self.b.get(y)
    }

    /// The middle snake of a[a0..a1] × b[b0..b1]: a point (x, y) on an optimal path.
    fn middle(&self, a0: usize, a1: usize, b0: usize, b1: usize) -> (usize, usize) {
        let n = to_isize(a1 - a0);
        let m = to_isize(b1 - b0);
        let delta = n - m;
        let odd = delta & 1 != 0;
        let max = (n + m + 1) / 2 + 1;
        let mut vf = V::new(max + 1);
        let mut vb = V::new(max + 1);
        for d in 0..=max {
            // forward: furthest x on each diagonal k = x - y
            let mut k = -d;
            while k <= d {
                let down = k == -d || (k != d && vf.at(k - 1) < vf.at(k + 1));
                let mut x = if down { vf.at(k + 1) } else { vf.at(k - 1) + 1 };
                let mut y = x - k;
                while x < n && y < m && self.eq(a0 + to_usize(x), b0 + to_usize(y)) {
                    x += 1;
                    y += 1;
                }
                vf.put(k, x);
                // the reverse diagonal of the same line is delta - k
                if odd && (delta - k).abs() < d && x + vb.at(delta - k) >= n {
                    return (a0 + to_usize(x), b0 + to_usize(y));
                }
                k += 2;
            }
            // backward, in reversed coordinates
            let mut k = -d;
            while k <= d {
                let down = k == -d || (k != d && vb.at(k - 1) < vb.at(k + 1));
                let mut x = if down { vb.at(k + 1) } else { vb.at(k - 1) + 1 };
                let mut y = x - k;
                while x < n && y < m && self.eq(a1 - 1 - to_usize(x), b1 - 1 - to_usize(y)) {
                    x += 1;
                    y += 1;
                }
                vb.put(k, x);
                if !odd && (delta - k).abs() <= d && x + vf.at(delta - k) >= n {
                    return (a1 - to_usize(x), b1 - to_usize(y));
                }
                k += 2;
            }
        }
        (a1, b1)
    }

    fn compare(&mut self, mut a0: usize, mut a1: usize, mut b0: usize, mut b1: usize) {
        while a0 < a1 && b0 < b1 && self.eq(a0, b0) {
            a0 += 1;
            b0 += 1;
        }
        while a0 < a1 && b0 < b1 && self.eq(a1 - 1, b1 - 1) {
            a1 -= 1;
            b1 -= 1;
        }
        if a0 == a1 {
            self.cb.set_range(b0, b1);
        } else if b0 == b1 {
            self.ca.set_range(a0, a1);
        } else {
            let (x, y) = self.middle(a0, a1, b0, b1);
            // a split at a corner would not shrink the problem: take the whole box
            if (x, y) == (a0, b0) || (x, y) == (a1, b1) {
                self.ca.set_range(a0, a1);
                self.cb.set_range(b0, b1);
                return;
            }
            self.compare(a0, x, b0, y);
            self.compare(x, a1, y, b1);
        }
    }
}

/// Does a run of changes starting at `p` in this file line up with changed
/// lines in the other file? The run sits after this file's u-th unchanged line;
/// it lines up if the other file has changed lines right after its own u-th
/// unchanged line (the two then print as one replacement).
fn aligned_with_change(this: &Flags, other: &Flags, p: usize) -> bool {
    let u = (0..p).filter(|&i| !this.get(i)).count();
    let mut seen = 0;
    let mut j = 0;
    while seen < u && j < other.len() {
        if !other.get(j) {
            seen += 1;
        }
        j += 1;
    }
    other.get(j)
}

/// Slide every run of changes in `lines` to its canonical place.
fn shift(lines: &[&str], ch: &mut Flags, other: &Flags) {
    let n = lines.len();
    let line = |i: usize| lines.get(i).copied();
    let mut i = 0;
    while i < n {
        if !ch.get(i) {
            i += 1;
            continue;
        }
        let mut start = i;
        let mut end = i;
        while end < n && ch.get(end) {
            end += 1;
        }
        loop {
            let len = end - start;
            // as far up as equal lines allow, merging with runs met on the way
            while start > 0 && line(start - 1) == line(end - 1) {
                start -= 1;
                end -= 1;
                ch.set(start, true);
                ch.set(end, false);
                while start > 0 && ch.get(start - 1) {
                    start -= 1;
                }
            }
            // then as far down, remembering the lowest place that lines up with the other file
            let mut corresponding = aligned_with_change(ch, other, start).then_some(end);
            while end < n && line(start) == line(end) {
                ch.set(start, false);
                ch.set(end, true);
                start += 1;
                end += 1;
                while end < n && ch.get(end) {
                    end += 1;
                }
                if aligned_with_change(ch, other, start) {
                    corresponding = Some(end);
                }
            }
            if end - start == len {
                // back up to the place that lines up, if there was one
                if let Some(c) = corresponding {
                    while end > c {
                        start -= 1;
                        end -= 1;
                        ch.set(start, true);
                        ch.set(end, false);
                    }
                }
                break;
            }
        }
        i = end;
    }
}

/// Which lines of `a` and `b` differ (deleted from a, inserted in b).
pub fn changes(a: &[&str], b: &[&str]) -> (Vec<bool>, Vec<bool>) {
    const HORIZON: usize = 3;
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a.get(pre) == b.get(pre) {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre
        && suf < b.len() - pre
        && a.get(a.len() - 1 - suf) == b.get(b.len() - 1 - suf)
    {
        suf += 1;
    }
    let lo = pre - pre.min(HORIZON);
    let tail = suf - suf.min(HORIZON);
    let ra = a.get(lo..a.len() - tail).unwrap_or(&[]);
    let rb = b.get(lo..b.len() - tail).unwrap_or(&[]);
    let mut c = Ctx {
        a: ra,
        b: rb,
        ca: Flags(vec![false; ra.len()]),
        cb: Flags(vec![false; rb.len()]),
    };
    c.compare(0, ra.len(), 0, rb.len());
    let (mut ca, mut cb) = (c.ca, c.cb);
    shift(ra, &mut ca, &cb);
    shift(rb, &mut cb, &ca);
    let mut fa = vec![false; a.len()];
    let mut fb = vec![false; b.len()];
    for (i, f) in ca.0.iter().enumerate() {
        if let Some(t) = fa.get_mut(lo + i) {
            *t = *f;
        }
    }
    for (i, f) in cb.0.iter().enumerate() {
        if let Some(t) = fb.get_mut(lo + i) {
            *t = *f;
        }
    }
    (fa, fb)
}

fn range(start0: usize, len: usize) -> String {
    match len {
        0 => format!("{start0},0"),
        1 => format!("{}", start0 + 1),
        _ => format!("{},{len}", start0 + 1),
    }
}

/// `diff -u --label <la> --label <lb>` of two texts; empty if they are equal.
pub fn unified(old: &str, new: &str, la: &str, lb: &str) -> String {
    const CONTEXT: usize = 3;
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (ca, cb) = changes(&a, &b);
    let is = |v: &[bool], i: usize| v.get(i).copied().unwrap_or(false);
    // the edit script as blocks: (a_start, a_len, b_start, b_len)
    let mut blocks: Vec<(usize, usize, usize, usize)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && !is(&ca, i) && !is(&cb, j) {
            i += 1;
            j += 1;
            continue;
        }
        let (si, sj) = (i, j);
        while i < a.len() && is(&ca, i) {
            i += 1;
        }
        while j < b.len() && is(&cb, j) {
            j += 1;
        }
        if i == si && j == sj {
            break;
        }
        blocks.push((si, i - si, sj, j - sj));
    }
    if blocks.is_empty() {
        return String::new();
    }
    let la_line = |k: usize| a.get(k).copied().unwrap_or("");
    let mut out = format!("--- {la}\n+++ {lb}\n");
    let mut k = 0;
    while let Some(&(fa, _, fb, _)) = blocks.get(k) {
        // a hunk: blocks closer than 2 × context unchanged lines
        let mut e = k;
        while let (Some(&(ai, al, _, _)), Some(&(ni, _, _, _))) = (blocks.get(e), blocks.get(e + 1))
        {
            if ni - (ai + al) <= 2 * CONTEXT {
                e += 1;
            } else {
                break;
            }
        }
        let (la_, ll, lb_, lbl) = blocks.get(e).copied().unwrap_or((fa, 0, fb, 0));
        let pre = fa.min(CONTEXT).min(fb);
        let a_start = fa - pre;
        let b_start = fb - pre;
        let a_end = (la_ + ll + CONTEXT).min(a.len());
        let post = a_end - (la_ + ll);
        let b_end = (lb_ + lbl + post).min(b.len());
        let _ = writeln!(
            out,
            "@@ -{} +{} @@",
            range(a_start, a_end - a_start),
            range(b_start, b_end - b_start)
        );
        let mut ai = a_start;
        for &(bi, bl, ci, cl) in blocks.get(k..=e).unwrap_or(&[]) {
            while ai < bi {
                let _ = writeln!(out, " {}", la_line(ai));
                ai += 1;
            }
            for l in a.get(bi..bi + bl).unwrap_or(&[]) {
                let _ = writeln!(out, "-{l}");
            }
            for l in b.get(ci..ci + cl).unwrap_or(&[]) {
                let _ = writeln!(out, "+{l}");
            }
            ai = bi + bl;
        }
        while ai < a_end {
            let _ = writeln!(out, " {}", la_line(ai));
            ai += 1;
        }
        k = e + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_changes() {
        assert_eq!(unified("a\nb\nc\n", "a\nb\nc\n", "x", "y"), "");
        assert_eq!(
            unified("a\nb\nc\n", "a\nB\nc\n", "x", "y"),
            "--- x\n+++ y\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"
        );
        assert_eq!(
            unified("", "a\n", "x", "y"),
            "--- x\n+++ y\n@@ -0,0 +1 @@\n+a\n"
        );
        assert_eq!(
            unified(
                "1\n2\n3\n4\n5\n6\n7\n8\n9\n",
                "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n",
                "x",
                "y"
            ),
            "--- x\n+++ y\n@@ -7,3 +7,4 @@\n 7\n 8\n 9\n+10\n"
        );
    }

    #[test]
    fn like_gnu_on_repeated_lines() {
        // from GNU diff 3.10: the tail is matched first, three lines of it stay in play
        let d = unified(
            "a\nQ\n1\nx\nx\nx\nx\nx\nx\nx\nx\nz\n",
            "a\nR\nQ\n1\nx\nx\nx\nx\nx\nx\nx\nx\nx\nz\n",
            "A",
            "B",
        );
        assert_eq!(
            d,
            "--- A\n+++ B\n@@ -1,9 +1,11 @@\n a\n+R\n Q\n 1\n x\n x\n x\n+x\n x\n x\n x\n"
        );
    }
}
