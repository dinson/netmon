// Small dependency-free tokenizer-based highlighter. Output is an array of
// [class, text] tokens that are rendered as React text nodes (never as HTML).
export type Tok = [cls: string, text: string]
export type Lang = 'json' | 'xml' | 'css' | 'js' | 'plain'

const RULES: Record<Exclude<Lang, 'plain'>, [string, RegExp][]> = {
  json: [
    ['tk-key', /"(?:\\.|[^"\\])*"(?=\s*:)/y],
    ['tk-str', /"(?:\\.|[^"\\])*"/y],
    ['tk-num', /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y],
    ['tk-kw', /\b(?:true|false|null)\b/y],
    ['tk-punc', /[{}\[\],:]/y],
  ],
  xml: [
    ['tk-com', /<!--[\s\S]*?-->/y],
    ['tk-com', /<!\[CDATA\[[\s\S]*?\]\]>/y],
    ['tk-tag', /<\/?[A-Za-z_!?][\w:.-]*/y],
    ['tk-attr', /[A-Za-z_:][\w:.-]*(?=\s*=)/y],
    ['tk-str', /"[^"]*"|'[^']*'/y],
    ['tk-tag', /\/?\??>/y],
  ],
  css: [
    ['tk-com', /\/\*[\s\S]*?\*\//y],
    ['tk-str', /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/y],
    ['tk-num', /#[0-9a-fA-F]{3,8}\b|-?\d+(?:\.\d+)?(?:px|em|rem|%|vh|vw|s|ms)?/y],
    ['tk-attr', /[-\w]+(?=\s*:)/y],
    ['tk-tag', /[.#]?[A-Za-z][\w-]*(?=[^{}]*\{)/y],
    ['tk-punc', /[{}();:,]/y],
  ],
  js: [
    ['tk-com', /\/\/[^\n]*|\/\*[\s\S]*?\*\//y],
    ['tk-str', /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`/y],
    ['tk-kw', /\b(?:function|return|var|let|const|if|else|for|while|do|switch|case|break|continue|new|this|class|extends|import|export|from|default|async|await|try|catch|finally|throw|typeof|instanceof|in|of|null|undefined|true|false)\b/y],
    ['tk-num', /\b\d+(?:\.\d+)?\b/y],
    ['tk-punc', /[{}()[\];,.<>=+\-*/%!&|?:]/y],
  ],
}

export function highlight(text: string, lang: Lang): Tok[] {
  if (lang === 'plain') return [['', text]]
  const rules = RULES[lang]
  const out: Tok[] = []
  let plain = ''
  let i = 0
  const flush = () => { if (plain) { out.push(['', plain]); plain = '' } }
  while (i < text.length) {
    let hit = false
    for (const [cls, re] of rules) {
      re.lastIndex = i
      const m = re.exec(text)
      if (m && m[0].length > 0) {
        flush()
        out.push([cls, m[0]])
        i += m[0].length
        hit = true
        break
      }
    }
    if (!hit) { plain += text[i]; i++ }
  }
  flush()
  // merge adjacent plain tokens already handled; return
  return out
}

export function prettyJSON(text: string): string | null {
  try { return JSON.stringify(JSON.parse(text), null, 2) } catch { return null }
}

export function prettyXML(src: string): string {
  const parts = src.replace(/>\s+</g, '><').replace(/></g, '>\n<').split('\n')
  let depth = 0
  const out: string[] = []
  for (const raw of parts) {
    const line = raw.trim()
    if (!line) continue
    if (/^<\//.test(line)) depth = Math.max(0, depth - 1)
    out.push('  '.repeat(depth) + line)
    if (/^<[^!?/][^>]*[^/]>$/.test(line) && !/<\/[^>]+>$/.test(line)) depth++
  }
  return out.join('\n')
}

export function hexdump(bytes: Uint8Array, max = 64 * 1024): string {
  const n = Math.min(bytes.length, max)
  const lines: string[] = []
  for (let o = 0; o < n; o += 16) {
    let hex = '', asc = ''
    for (let j = 0; j < 16; j++) {
      if (o + j < n) {
        const b = bytes[o + j]
        hex += b.toString(16).padStart(2, '0') + ' '
        asc += b >= 32 && b < 127 ? String.fromCharCode(b) : '.'
      } else hex += '   '
      if (j === 7) hex += ' '
    }
    lines.push(`${o.toString(16).padStart(8, '0')}  ${hex} |${asc}|`)
  }
  if (bytes.length > n) lines.push(`... ${bytes.length - n} more bytes (download for full content)`)
  return lines.join('\n')
}
