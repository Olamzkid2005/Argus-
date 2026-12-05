/**
 * TSV reader used by the skill importer.
 *
 * The upstream metadata files are tab-separated with RFC-4180 style quoting
 * (descriptions contain `"`, doubled inside quoted fields). Python's csv
 * module produced them, so this reader mirrors its behaviour: a field is
 * quoted only when it starts with `"`, and `""` inside a quoted field is a
 * literal quote. Tabs are never quoted away, so splitting on tab alone is
 * unsafe for the 76 quoted rows in INDEX.tsv.
 */

export type TsvRow = Record<string, string>

export function parseTsv(content: string): TsvRow[] {
  const rows: string[][] = []
  const lines = content.split(/\r?\n/)
  for (const line of lines) {
    if (line.length === 0) continue
    rows.push(parseLine(line))
  }
  if (rows.length === 0) return []
  const header = rows[0]
  return rows.slice(1).map((fields) => {
    const row: TsvRow = {}
    for (let i = 0; i < header.length; i++) row[header[i]] = fields[i] ?? ""
    return row
  })
}

function parseLine(line: string): string[] {
  const fields: string[] = []
  let i = 0
  while (i <= line.length) {
    if (line[i] === '"') {
      // Quoted field: consume until the closing quote, unescaping "".
      let value = ""
      i++
      while (i < line.length) {
        if (line[i] === '"') {
          if (line[i + 1] === '"') {
            value += '"'
            i += 2
            continue
          }
          i++
          break
        }
        value += line[i]
        i++
      }
      fields.push(value)
      if (line[i] === "\t") i++
      else break
    } else {
      const next = line.indexOf("\t", i)
      if (next === -1) {
        fields.push(line.slice(i))
        break
      }
      fields.push(line.slice(i, next))
      i = next + 1
    }
  }
  return fields
}
