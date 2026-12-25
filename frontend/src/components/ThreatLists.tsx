import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { fetchThreatLists, saveThreatLists, type ThreatList } from "@/lib/api";
import { useToast } from "@/hooks/useToast";

/** Which public threat lists the findings use. MITRE ATT&CK is by itself; the rest also have one switch for all. */
export function ThreatLists() {
  const toast = useToast();
  const [lists, setLists] = useState<ThreatList[]>([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetchThreatLists()
      .then(setLists)
      .catch((e) => toast.error(e instanceof Error ? e.message : "Failed to load the threat lists"));
  }, [toast]);

  const change = async (ids: string[], on: boolean) => {
    const off = lists.filter((l) => (ids.includes(l.id) ? !on : !l.on)).map((l) => l.id);
    setSaving(true);
    try {
      setLists(await saveThreatLists(off));
      toast.success("Threat lists saved. Open listings use them the next time they are loaded.");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not save the threat lists");
    } finally {
      setSaving(false);
    }
  };

  if (!lists.length) return null;
  const mitre = lists.filter((l) => l.id === "attack");
  const others = lists.filter((l) => l.id !== "attack");
  const on = others.filter((l) => l.on).length;

  const row = (name: string, what: string, checked: boolean, some: boolean, ids: string[]) => (
    <label key={name} className="flex cursor-pointer items-start gap-2 rounded-md px-1.5 py-1.5 text-sm hover:bg-accent">
      <input
        type="checkbox"
        role="switch"
        checked={checked}
        disabled={saving}
        ref={(box) => {
          if (box) box.indeterminate = some;
        }}
        onChange={(e) => change(ids, e.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--color-primary)]"
      />
      <span>
        <span className="block text-foreground">{name}</span>
        <span className="block text-xs text-muted-foreground">{what}</span>
      </span>
    </label>
  );

  return (
    <div className="mb-6 rounded-xl border border-border bg-card p-4">
      <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold text-foreground">
        <ShieldCheck size={15} /> Threat lists
      </h2>
      <p className="mb-3 text-xs text-muted-foreground">
        Which public threat lists Investigate uses. They are built into Trawl, so nothing is
        fetched. Switching a list on again brings everything back.
      </p>
      {mitre.map((l) => row(l.name, l.what, l.on, false, [l.id]))}
      {row("The other lists", "All of the ones below at once.", on === others.length, on > 0 && on < others.length, others.map((l) => l.id))}
      <div className="ml-6">{others.map((l) => row(l.name, l.what, l.on, false, [l.id]))}</div>
    </div>
  );
}
