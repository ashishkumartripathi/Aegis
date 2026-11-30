import { Bot, FileText, LayoutDashboard, Wrench } from "lucide-react";

export type ViewKey = "dashboard" | "agent" | "remediation" | "report";

const TABS: { key: ViewKey; label: string; icon: typeof Bot }[] = [
  { key: "dashboard", label: "Security Dashboard", icon: LayoutDashboard },
  { key: "agent", label: "Agent Activity", icon: Bot },
  { key: "remediation", label: "Remediation", icon: Wrench },
  { key: "report", label: "Security Report", icon: FileText },
];

interface Props {
  view: ViewKey;
  onChange: (view: ViewKey) => void;
  stepCount: number;
  pendingApprovals: number;
  agentStatus: string | null;
}

export default function ViewSwitcher({ view, onChange, stepCount, pendingApprovals, agentStatus }: Props) {
  return (
    <nav
      aria-label="Primary views"
      className="flex w-full items-center gap-1 overflow-x-auto rounded-xl border border-line bg-surface p-1"
    >
      {TABS.map(({ key, label, icon: Icon }) => {
        const active = view === key;
        const badge =
          key === "agent" ? stepCount : key === "remediation" ? pendingApprovals : 0;
        return (
          <button
            key={key}
            type="button"
            onClick={() => onChange(key)}
            aria-current={active ? "page" : undefined}
            className={`flex min-w-fit flex-1 items-center justify-center gap-2 rounded-lg px-3 py-2 text-[12px] font-semibold transition ${
              active
                ? "bg-accent text-accent-fg shadow-pill"
                : "text-body hover:bg-accent-soft hover:text-heading"
            }`}
          >
            <Icon className="h-4 w-4" />
            <span className="whitespace-nowrap">{label}</span>
            {badge > 0 && (
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[11px] font-bold ${
                  active
                    ? "bg-white/20 text-white"
                    : key === "remediation"
                      ? "bg-[#FFF7ED] text-[#C2410C] ring-1 ring-[#FDBA74]"
                      : "bg-info-tint text-info-fg ring-1 ring-info-border"
                }`}
              >
                {badge}
              </span>
            )}
          </button>
        );
      })}
      {agentStatus === "awaiting_approval" && (
        <span className="ml-1 hidden whitespace-nowrap rounded-full border border-[#FDBA74] bg-[#FFF7ED] px-2 py-1 text-[11px] font-bold uppercase tracking-wide text-[#C2410C] lg:inline">
          Awaiting approval
        </span>
      )}
    </nav>
  );
}
