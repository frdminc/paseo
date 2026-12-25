import { useMemo, type ReactElement } from "react";
import { Text, View } from "react-native";
import { StyleSheet } from "react-native-unistyles";
import { useTranslation } from "react-i18next";
import type { WorkspaceLabelColor } from "@getpaseo/protocol/workspace-labels";
import { Button } from "@/components/ui/button";
import { FormTextInput } from "@/components/ui/form-field";
import { identityForeground } from "@/styles/identity-colors";
import { inlineUnistylesStyle } from "@/styles/unistyles-inline-style";

const PREVIEW_SIZE = 16;

/**
 * Shared custom 6-digit hex color editor used by both label creation and label editing.
 *
 * When the connected host does not advertise `workspaceLabelCustomColors`, editing stays gated
 * with clear update guidance instead of silently dropping the custom color or emulating it locally.
 */
export function WorkspaceLabelCustomColorControl({
  value,
  resetKey,
  activeCustomColor,
  fallbackColor,
  error,
  disabled = false,
  supported,
  onChangeText,
  onClear,
  onSubmitEditing,
  testIDPrefix,
}: {
  value: string;
  /** Changing this key resets the uncontrolled input buffer (e.g., on clear or preset click). */
  resetKey: string | number;
  activeCustomColor: string | null;
  fallbackColor: WorkspaceLabelColor;
  error: string | null;
  disabled?: boolean;
  supported: boolean;
  onChangeText: (value: string) => void;
  onClear: () => void;
  onSubmitEditing?: () => void;
  testIDPrefix: string;
}): ReactElement {
  const { t } = useTranslation();
  const preview = useMemo(
    () => (
      <View
        style={[
          styles.preview,
          activeCustomColor
            ? inlineUnistylesStyle({ backgroundColor: activeCustomColor })
            : fallbackFillStyle(fallbackColor),
        ]}
        testID={`${testIDPrefix}-preview`}
      />
    ),
    [activeCustomColor, fallbackColor, testIDPrefix],
  );

  if (!supported) {
    return (
      <Text style={styles.updateHint} testID={`${testIDPrefix}-unsupported`}>
        {t("workspaceLabels.customColor.updateHost")}
      </Text>
    );
  }

  const canClear = value.trim().length > 0 || activeCustomColor !== null;

  return (
    <View style={styles.container} testID={testIDPrefix}>
      <View style={styles.row}>
        <View style={styles.inputWrapper}>
          <FormTextInput
            size="sm"
            leading={preview}
            monospace
            invalid={Boolean(error)}
            initialValue={value}
            resetKey={resetKey}
            onChangeText={onChangeText}
            onSubmitEditing={onSubmitEditing}
            placeholder={t("workspaceLabels.customColor.placeholder")}
            accessibilityLabel={t("workspaceLabels.customColor.label")}
            autoCapitalize="none"
            autoCorrect={false}
            editable={!disabled}
            returnKeyType="done"
            testID={`${testIDPrefix}-input`}
          />
        </View>
        {canClear ? (
          <Button
            variant="outline"
            size="sm"
            disabled={disabled}
            onPress={onClear}
            accessibilityLabel={t("workspaceLabels.customColor.clear")}
            testID={`${testIDPrefix}-clear`}
          >
            {t("workspaceLabels.customColor.clear")}
          </Button>
        ) : null}
      </View>
      {error ? (
        <Text accessibilityRole="alert" style={styles.errorText} testID={`${testIDPrefix}-error`}>
          {error}
        </Text>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create((theme) => ({
  container: {
    gap: theme.spacing[1],
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    gap: theme.spacing[2],
  },
  inputWrapper: {
    flex: 1,
    minWidth: 0,
  },
  preview: {
    width: PREVIEW_SIZE,
    height: PREVIEW_SIZE,
    borderRadius: theme.borderRadius.full,
    borderWidth: theme.borderWidth[1],
    borderColor: theme.colors.borderAccent,
    flexShrink: 0,
  },
  updateHint: {
    color: theme.colors.foregroundMuted,
    fontSize: theme.fontSize.sm,
    lineHeight: 16,
  },
  errorText: {
    color: theme.colors.destructive,
    fontSize: theme.fontSize.sm,
    lineHeight: 16,
  },
  fillViolet: { backgroundColor: identityForeground("violet", theme.colorScheme) },
  fillSky: { backgroundColor: identityForeground("sky", theme.colorScheme) },
  fillEmerald: { backgroundColor: identityForeground("emerald", theme.colorScheme) },
  fillOrange: { backgroundColor: identityForeground("orange", theme.colorScheme) },
  fillPink: { backgroundColor: identityForeground("pink", theme.colorScheme) },
  fillIndigo: { backgroundColor: identityForeground("indigo", theme.colorScheme) },
  fillTeal: { backgroundColor: identityForeground("teal", theme.colorScheme) },
  fillRed: { backgroundColor: identityForeground("red", theme.colorScheme) },
  fillAmber: { backgroundColor: identityForeground("amber", theme.colorScheme) },
  fillBlue: { backgroundColor: identityForeground("blue", theme.colorScheme) },
}));

function fallbackFillStyle(color: WorkspaceLabelColor) {
  switch (color) {
    case "violet":
      return styles.fillViolet;
    case "sky":
      return styles.fillSky;
    case "emerald":
      return styles.fillEmerald;
    case "orange":
      return styles.fillOrange;
    case "pink":
      return styles.fillPink;
    case "indigo":
      return styles.fillIndigo;
    case "teal":
      return styles.fillTeal;
    case "red":
      return styles.fillRed;
    case "amber":
      return styles.fillAmber;
    case "blue":
      return styles.fillBlue;
  }
}
