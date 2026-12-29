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

async function expectHighlightedMessageContains(
  page: Page,
  needle: string,
  expectedText: string,
  forbiddenText: string,
) {
  await expect
    .poll(() =>
      page.evaluate(() => {
        const entry = Array.from(CSS.highlights.entries()).find(([name]) =>
          name.startsWith("paseo-chat-find-"),
        );
        const ranges = entry ? Array.from(entry[1]) : [];
        const range = ranges[0];
        if (!(range instanceof Range)) return null;
        const message =
          range.startContainer.parentElement?.closest<HTMLElement>("[data-message-id]");
        return {
          texts: ranges.map((item) => item.toString()),
          messageText: message?.textContent ?? "",
        };
      }),
    )
    .toEqual({
      texts: [needle],
      messageText: expect.stringContaining(expectedText),
    });
  const messageText = await page.evaluate(() => {
    const entry = Array.from(CSS.highlights.entries()).find(([name]) =>
      name.startsWith("paseo-chat-find-"),
    );
    const range = entry && Array.from(entry[1])[0];
    if (!(range instanceof Range)) return "";
    return (
      range.startContainer.parentElement?.closest<HTMLElement>("[data-message-id]")?.textContent ??
      ""
    );
  });
  expect(messageText).not.toContain(forbiddenText);
}

async function openCrossTabFindShortcut(page: Page) {
  await page.keyboard.press("ControlOrMeta+Alt+f");
  await expect(crossTabPanel(page)).toBeVisible();
  await expect(crossTabInput(page)).toBeFocused();
}

test("searches across open agent tabs, loads older matches on jump, highlights sidebar, and supports Tab+Enter", async ({
  page,
}) => {
  test.setTimeout(180_000);
  const needle = "cross-tab-shared-needle";
  const oldMarker = "marker-old";
  const recentMarker = "marker-recent";
  const wsA = await seedMockAgentWorkspace({
    repoPrefix: "cross-tab-a-",
    title: "Alpha One",
    initialPrompt: "Seed alpha one",
    featureValues: { mockAssistantResponse: `Alpha one mentions ${needle} first.` },
  });
  try {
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
      initialPrompt: `Beta older user ${needle} ${oldMarker}`,
      featureValues: { mockAssistantResponse: "Acknowledged." },
    });
    try {
      await Promise.all([
        wsA.client.waitForFinish(wsA.agentId, 15_000),
        wsA.client.waitForFinish(agentA2.id, 15_000),
        wsB.client.waitForFinish(wsB.agentId, 15_000),
      ]);
      for (let index = 1; index < 44; index++) {
        await wsB.client.sendAgentMessage(wsB.agentId, `Beta filler turn ${index}`);
        await wsB.client.waitForFinish(wsB.agentId, 15_000);
      }
      await wsB.client.sendAgentMessage(wsB.agentId, `Beta recent user ${needle} ${recentMarker}`);
      await wsB.client.waitForFinish(wsB.agentId, 15_000);

      // Open all three tabs so layoutByWorkspace holds both Workspace A tabs and Workspace B's tab.
      await openAgentRoute(page, wsB);
      await expect(page.getByText(`Beta recent user ${needle} ${recentMarker}`)).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByText(oldMarker)).toHaveCount(0);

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
      await expect(panel.getByText("Alpha One", { exact: true })).toBeVisible({ timeout: 15_000 });
      await expect(panel.getByText("Alpha Two", { exact: true })).toBeVisible({ timeout: 15_000 });
      await expect(panel.getByText("Beta One", { exact: true })).toBeVisible({ timeout: 15_000 });
      await expect(panel.getByTestId("cross-tab-find-match-2")).toContainText(oldMarker);
      await expect(panel.getByTestId("cross-tab-find-match-3")).toContainText(recentMarker);

      // Jump to Beta One's older out-of-tail match using keyboard selection.
      await crossTabInput(page).focus();
      await page.keyboard.press("ArrowDown"); // Alpha Two
      await page.keyboard.press("ArrowDown"); // Beta One marker-old
      await page.keyboard.press("Enter");

      await expect(
        page.locator(
          `[data-testid^="sidebar-workspace-reveal-highlight-"][data-testid$=":${wsB.workspaceId}"]`,
        ),
      ).toBeVisible({ timeout: 5_000 });
      await expect(crossTabPanel(page)).toHaveCount(0);
      await page.waitForURL((url) => url.pathname.includes(`/workspace/${wsB.workspaceId}`), {
        timeout: 15_000,
      });
      await expect(
        page.locator(`[data-testid^="sidebar-workspace-row-"][data-testid$=":${wsB.workspaceId}"]`),
      ).toBeVisible();
      await expect(findInPaneInput(page)).toHaveValue(needle);
      await expectHighlightedMessageContains(page, needle, oldMarker, recentMarker);

      // Reopen Cross-Tab Find on Beta, Tab onto match-0, ArrowDown to match-1 (marker-recent), and press Enter.
      await openCrossTabFindShortcut(page);
      await crossTabInput(page).fill(needle);
      const betaPanel = crossTabPanel(page);
      const firstRow = betaPanel.getByTestId("cross-tab-find-match-0");
      const secondRow = betaPanel.getByTestId("cross-tab-find-match-1");
      await expect(firstRow).toContainText(oldMarker, { timeout: 15_000 });
      await expect(secondRow).toContainText(recentMarker, { timeout: 15_000 });
      for (let step = 0; step < 12; step++) {
        await page.keyboard.press("Tab");
        const isFirstFocused = await firstRow.evaluate((el) => document.activeElement === el);
        if (isFirstFocused) break;
      }
      await expect(firstRow).toBeFocused();
      await page.keyboard.press("ArrowDown");
      await expect(secondRow).toBeFocused();
      await page.keyboard.press("Enter");

      await expect(crossTabPanel(page)).toHaveCount(0);
      await expect(findInPaneInput(page)).toHaveValue(needle);
      await expectHighlightedMessageContains(page, needle, recentMarker, oldMarker);
    } finally {
      await wsB.cleanup();
    }
  } finally {
    await wsA.cleanup();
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
