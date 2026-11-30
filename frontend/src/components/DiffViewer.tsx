interface Props {
  diff: string;
  maxHeight?: string;
}

/** Unified diff with palette-coded additions and removals. */
export default function DiffViewer({ diff, maxHeight = "18rem" }: Props) {
  return (
    <pre
      className="overflow-auto rounded-lg border border-code-border bg-code-bg py-2 font-mono text-[12px] leading-5"
      style={{ maxHeight }}
    >
      {diff.split("\n").map((line, index) => {
        const kind =
          line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")
            ? "meta"
            : line.startsWith("+")
              ? "add"
              : line.startsWith("-")
                ? "del"
                : "context";
        const className =
          kind === "meta" ? "diff-meta" : kind === "add" ? "diff-add" : kind === "del" ? "diff-del" : "";
        return (
          <span key={index} className={`diff-line ${className}`}>
            {line || " "}
          </span>
        );
      })}
    </pre>
  );
}
