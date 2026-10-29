use std::path::Path;

use proc_macro2::Span;

use crate::finding::Location;

const MAX_SNIPPET_LINES: usize = 5;

pub fn location_and_snippet(source: &str, span: Span, path: &Path) -> Option<(Location, String)> {
    let start = span.start();
    let end = span.end();

    // Without span-locations data, proc-macro2 reports line 0.
    if start.line == 0 || end.line == 0 {
        return None;
    }

    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return None;
    }

    let start_index = (start.line - 1).min(lines.len() - 1);
    let end_index = (end.line - 1).min(lines.len() - 1);
    let snippet_end = (start_index + MAX_SNIPPET_LINES - 1).min(end_index);

    let snippet = lines[start_index..=snippet_end].join("\n");
    let location = Location {
        path: path.to_path_buf(),
        line: start.line,
        column: start.column + 1,
        end_line: end.line,
        end_column: end.column + 1,
    };

    Some((location, snippet))
}

pub fn span_text(source: &str, span: Span) -> &str {
    let range = span.byte_range();
    source.get(range).unwrap_or("")
}
