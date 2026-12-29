import { expect, test, type Page } from "../support/fixtures";
import { runCommandCenterItem } from "../support/helpers/command-center";
import { openAgentRoute, seedMockAgentWorkspace } from "../support/helpers/mock-agent";

function findInPaneInput(page: Page) {
  return page.getByRole("textbox", { name: "Find in pane", exact: true });
}

function crossTabPanel(page: Page) {
  return page.getByTestId("cross-tab-find-panel");
}

function crossTabInput(page: Page) {
  return page.getByTestId("cross-tab-find-input");
}

async function expectChatFindHighlight(page: Page, text: string) {
  await expect
    .poll(() =>
      page.evaluate(() => {
        const entries = Array.from(CSS.highlights.entries()).filter(([name]) =>
          name.startsWith("paseo-chat-find-"),
        );
        const texts: string[] = [];
        for (const [, highlight] of entries) {
          for (const range of highlight) texts.push(range.toString());
        }
        return texts;
      }),
    )
    .toEqual([text]);
}

async function openCrossTabFindShortcut(page: Page) {
  await page.keyboard.press("ControlOrMeta+Alt+f");
  await expect(crossTabPanel(page)).toBeVisible();
  await expect(crossTabInput(page)).toBeFocused();
}

test("searches across open agent tabs, switches workspace/tab, and highlights matched message", async ({
  page,
}) => {
  test.setTimeout(120_000);
  const needle = "cross-tab-shared-needle";
  const wsA = await seedMockAgentWorkspace({
    repoPrefix: "cross-tab-a-",
    title: "Alpha One",
    initialPrompt: "Seed alpha one",
    featureValues: { mockAssistantResponse: `Alpha one mentions ${needle} first.` },
  });
  const agentA2 = await wsA.client.createAgent({
    provider: "mock",
    cwd: wsA.cwd,
    workspaceId: wsA.workspaceId,
    title: "Alpha Two",
    modeId: "load-test",
    model: "e2e-fast-stream",
    initialPrompt: "Seed alpha two",
    featureValues: { mockAssistantResponse: `Alpha two mentions ${needle} second.` },
  });
  const wsB = await seedMockAgentWorkspace({
    repoPrefix: "cross-tab-b-",
    title: "Beta One",
    initialPrompt: "Seed beta one",
    featureValues: { mockAssistantResponse: `Beta one mentions ${needle} remotely.` },
  });
  try {
    await Promise.all([
      wsA.client.waitForFinish(wsA.agentId, 15_000),
      wsA.client.waitForFinish(agentA2.id, 15_000),
      wsB.client.waitForFinish(wsB.agentId, 15_000),
    ]);

    // Open all three tabs so layoutByWorkspace holds both Workspace A tabs and Workspace B's tab.
    await openAgentRoute(page, wsB);
    await expect(page.getByTestId("assistant-message").first()).toBeVisible();
    await openAgentRoute(page, { workspaceId: wsA.workspaceId, agentId: agentA2.id });
    await expect(page.getByTestId("assistant-message").first()).toBeVisible();
    await openAgentRoute(page, wsA);
    await expect(page.getByTestId("assistant-message").first()).toBeVisible();

    await openCrossTabFindShortcut(page);
    await crossTabInput(page).fill(needle);

    const panel = crossTabPanel(page);
    await expect(panel.getByText("Alpha One", { exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(panel.getByText("Alpha Two", { exact: true })).toBeVisible();
    await expect(panel.getByText("Beta One", { exact: true })).toHaveCount(0);

    await panel.getByTestId("cross-tab-find-scope-all").click();
    await expect(panel.getByText("Beta One", { exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(panel.getByText("Alpha One", { exact: true })).toBeVisible();
    await expect(panel.getByText("Alpha Two", { exact: true })).toBeVisible();

    // Jump to Beta One's match using keyboard selection and verify workspace + tab + highlight.
    await crossTabInput(page).focus();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");

    await expect(crossTabPanel(page)).toHaveCount(0);
    await page.waitForURL((url) => url.pathname.includes(`/workspace/${wsB.workspaceId}`), {
      timeout: 15_000,
    });
    await expect(findInPaneInput(page)).toHaveValue(needle);
    await expectChatFindHighlight(page, needle);
    await expect(page.getByText(`Beta one mentions ${needle} remotely.`)).toBeVisible();
  } finally {
    await wsA.cleanup();
    await wsB.cleanup();
  }
});

test("transitions between single-tab Find, Cross-Tab Find, and Command Center without breaking Focus Mode", async ({
  page,
}) => {
  test.setTimeout(120_000);
  const needle = "scope-transition-needle";
  const ws = await seedMockAgentWorkspace({
    repoPrefix: "cross-tab-scope-",
    title: "Scope Agent",
    initialPrompt: "Seed scope agent",
    featureValues: { mockAssistantResponse: `Message contains ${needle}.` },
  });
  try {
    await ws.client.waitForFinish(ws.agentId, 15_000);
    await openAgentRoute(page, ws);
    await expect(page.getByTestId("assistant-message").first()).toBeVisible();

    // Single-tab Cmd+F -> All tabs preserves query.
    await page.getByTestId("assistant-message").filter({ visible: true }).last().click();
    await page.keyboard.press("ControlOrMeta+f");
    await expect(findInPaneInput(page)).toBeFocused();
    await findInPaneInput(page).fill(needle);
    await page.getByTestId("chat-find-scope-all").click();

    await expect(crossTabPanel(page)).toBeVisible();
    await expect(crossTabInput(page)).toHaveValue(needle);
    await expect(crossTabPanel(page).getByText("Scope Agent", { exact: true })).toBeVisible({
      timeout: 15_000,
    });

    // Cross-Tab Find -> This tab returns to ChatFind with query preserved.
    await crossTabPanel(page).getByTestId("cross-tab-find-scope-this-tab").click();
    await expect(crossTabPanel(page)).toHaveCount(0);
    await expect(findInPaneInput(page)).toHaveValue(needle);
    await expectChatFindHighlight(page, needle);

    // Close ChatFind, then verify Command Center entry opens Cross-Tab Find.
    await findInPaneInput(page).press("Escape");
    await expect(findInPaneInput(page)).toHaveCount(0);
    await runCommandCenterItem(page, "Find across tabs");
    await expect(crossTabPanel(page)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(crossTabPanel(page)).toHaveCount(0);

    // Focus Mode keeps Cmd+Shift+F / Ctrl+Shift+F and does not open Cross-Tab Find.
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    await page.keyboard.press("ControlOrMeta+Shift+f");
    await expect(crossTabPanel(page)).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Exit focus mode" })).toBeVisible();
  } finally {
    await ws.cleanup();
  }
});
