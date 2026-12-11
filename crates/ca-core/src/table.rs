//! Tables as `column -t -s $'\t'` (util-linux) prints them: every column but
//! the last padded to its widest cell plus two spaces, the last as is; empty
//! cells keep their column. Widths count characters (the Bash version forces a
//! UTF-8 locale, so ✓ is one column wide).

/// Render rows (the header is the first row).
pub fn column(rows: &[Vec<String>]) -> String {
    let ncols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0usize; ncols];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(c.chars().count());
            }
        }
    }
    let mut out = String::new();
    for r in rows {
        for (i, w) in widths.iter().enumerate() {
            let cell = r.get(i).map_or("", String::as_str);
            out.push_str(cell);
            if i + 1 < ncols {
                out.extend(std::iter::repeat_n(' ', w - cell.chars().count() + 2));
            }
        }
        out.push('\n');
    }
    out
}

/// A header row from tab-separated names.
pub fn header(names: &str) -> Vec<String> {
    names.split('\t').map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(s: &str) -> Vec<String> {
        s.split('\t').map(str::to_owned).collect()
    }

    #[test]
    fn like_util_linux_column() {
        let t = column(&[row("a\t\tc"), row("xx\ty\tz"), row("q\tw\t")]);
        assert_eq!(t, "a      c\nxx  y  z\nq   w  \n");
        assert_eq!(
            column(&[row("✓ ok\tz"), row("ab\tc")]),
            "✓ ok  z\nab    c\n"
        );
    }
}
