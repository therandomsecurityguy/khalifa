// Single-quoted Gremlin string literal with backslash and quote escaping.
// Values that reach a traversal come from stored proposals, findings, or
// configuration, so every caller building a query from data must go through
// here rather than templating `'${value}'` directly.
export function gremlinLiteral(value: string): string {
  return `'${value.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}
