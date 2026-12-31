import { memo } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../ui/table'
import { tooMuchMarkdown } from '../../lib/markdown-limits'
import { cn } from '../../lib/utils'
import { CodeBlock } from './CodeBlock'

export const MarkdownBody = memo(function MarkdownBody({ text, className }: { text: string; className?: string }) {
  if (tooMuchMarkdown(text)) {
    return (
      <div className={cn('min-w-0 space-y-2.5 text-sm', className)}>
        <p className="text-muted-foreground">Shown as plain text: this message has a table that is too large, or too much markup, to draw.</p>
        <CodeBlock code={text} language="markdown" />
      </div>
    )
  }
  return (
    <div className={cn('min-w-0 space-y-2.5 text-sm leading-relaxed break-words [&>:first-child]:mt-0 [&>:is(p,ul,ol,blockquote)]:max-w-[80ch]', className)}>
      <Markdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ node: _node, ...props }) => (
            <a {...props} target="_blank" rel="noopener noreferrer" className="font-medium text-foreground underline decoration-muted-foreground underline-offset-2 hover:decoration-foreground" />
          ),
          // Never load: target-steered text could beacon data out through an image URL.
          img: ({ alt, src }) => (
            <span className="text-muted-foreground">
              {alt ? `${alt} ` : null}
              {typeof src === 'string' && src ? <span className="font-mono text-xs break-all">{src}</span> : null}
            </span>
          ),
          p: ({ node: _node, ...props }) => <p {...props} className="whitespace-pre-wrap" />,
          ul: ({ node: _node, ...props }) => <ul {...props} className="list-disc space-y-1 pl-5" />,
          ol: ({ node: _node, ...props }) => <ol {...props} className="list-decimal space-y-1 pl-5" />,
          h1: ({ node: _node, ...props }) => <h1 {...props} className="mt-4 text-base font-semibold" />,
          h2: ({ node: _node, ...props }) => <h2 {...props} className="mt-4 text-[0.95rem] font-semibold" />,
          h3: ({ node: _node, ...props }) => <h3 {...props} className="mt-3 text-sm font-semibold" />,
          h4: ({ node: _node, ...props }) => <h4 {...props} className="mt-3 text-sm font-medium" />,
          hr: () => <hr className="my-4 border-border" />,
          blockquote: ({ node: _node, ...props }) => (
            <blockquote {...props} className="border-l-2 border-border pl-3 text-muted-foreground" />
          ),
          pre: ({ children }) => <>{children}</>,
          code: ({ node: _node, className: cls, children, ...props }) => {
            const lang = /language-(\w+)/.exec(cls ?? '')?.[1]
            const text = String(children)
            if (!lang && !text.includes('\n')) {
              return (
                <code {...props} className="rounded bg-muted px-1 py-0.5 font-mono text-xs">
                  {children}
                </code>
              )
            }
            return <CodeBlock code={text.replace(/\n$/, '')} language={lang} />
          },
          table: ({ node: _node, ...props }) => (
            <div className="overflow-hidden rounded-lg border border-border">
              <Table {...props} />
            </div>
          ),
          thead: ({ node: _node, ...props }) => <TableHeader {...props} className="bg-muted/60" />,
          tbody: ({ node: _node, ...props }) => <TableBody {...props} />,
          tr: ({ node: _node, ...props }) => <TableRow {...props} />,
          th: ({ node: _node, ...props }) => <TableHead {...props} className="h-8 px-3" />,
          td: ({ node: _node, ...props }) => <TableCell {...props} className="px-3 py-1.5 align-top whitespace-normal" />,
        }}
      >
        {text}
      </Markdown>
    </div>
  )
})
