import { queryClient as appQueryClient } from "@/data/query-client";
import { loadAppSettingsFromStorage, saveAppSettings } from "@/hooks/use-settings";
import {
  APP_SETTINGS_QUERY_KEY,
  normalizeAppSettings,
  type AppSettings,
} from "@/hooks/use-settings/storage";
import {
  sidebarNavPreferencesEqual,
  type SidebarNavPreference,
  type SidebarSection,
} from "@/sidebar-nav/model";

const SIDEBAR_PREFERENCE_FIELDS = {
  header: "sidebarNavItems",
  footer: "sidebarFooterItems",
} as const satisfies Record<SidebarSection, keyof AppSettings>;

export function orderingSettingsReady(): boolean {
  return appQueryClient.getQueryData<AppSettings>(APP_SETTINGS_QUERY_KEY) !== undefined;
}

export async function ensureOrderingSettingsHydrated(): Promise<AppSettings> {
  const loaded = await appQueryClient.ensureQueryData({
    queryKey: APP_SETTINGS_QUERY_KEY,
    queryFn: () => loadAppSettingsFromStorage(),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return normalizeAppSettings(loaded);
}

export function readOrderingSettings(): AppSettings {
  return normalizeAppSettings(appQueryClient.getQueryData<AppSettings>(APP_SETTINGS_QUERY_KEY));
}

export function subscribeOrderingSettings(
  listener: (current: AppSettings, previous: AppSettings | undefined) => void,
): () => void {
  const cached = appQueryClient.getQueryData<AppSettings>(APP_SETTINGS_QUERY_KEY);
  let lastSettings: AppSettings | undefined =
    cached !== undefined ? normalizeAppSettings(cached) : undefined;
  return appQueryClient.getQueryCache().subscribe((event) => {
    if (event.query.queryKey[0] !== APP_SETTINGS_QUERY_KEY[0]) return;
    if (event.type === "removed") {
      lastSettings = undefined;
      return;
    }
    if (event.type !== "updated" && event.type !== "added") return;
    const raw = event.query.state.data;
    if (raw === undefined) {
      lastSettings = undefined;
      return;
    }
    const next = normalizeAppSettings(raw);
    const previous = lastSettings;
    if (
      previous !== undefined &&
      previous.syncWorkspaceOrder === next.syncWorkspaceOrder &&
      previous.syncSidebarNavOrder === next.syncSidebarNavOrder &&
      sidebarNavPreferencesEqual(previous.sidebarNavItems, next.sidebarNavItems) &&
      sidebarNavPreferencesEqual(previous.sidebarFooterItems, next.sidebarFooterItems)
    ) {
      return;
    }
    lastSettings = next;
    listener(next, previous);
  });
}

export async function updateSidebarPreferencesFromSync(
  section: SidebarSection,
  compute: (current: readonly SidebarNavPreference[]) => SidebarNavPreference[],
): Promise<void> {
  const field = SIDEBAR_PREFERENCE_FIELDS[section];
  const current = readOrderingSettings();
  const candidate = compute(current[field]);
  if (sidebarNavPreferencesEqual(candidate, current[field])) return;
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: (latest) => {
      const next = compute(latest[field]);
      if (sidebarNavPreferencesEqual(next, latest[field])) return {};
      return { [field]: next };
    },
  });
}
