"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useRouter } from "next/navigation";
import { useState, type ChangeEvent } from "react";
import { useForm, useWatch } from "react-hook-form";

import {
  createTrivyTarget,
  updateTrivyTarget,
} from "@/cloudsneeker/actions/trivy";
import { BusyLabel } from "@/cloudsneeker/components/busy-label";
import {
  FormActions,
  FormAlert,
  FormChoiceGroup,
  FormField,
} from "@/cloudsneeker/components/form-layout";
import { RepositoryBranchField } from "@/cloudsneeker/components/repository-branch-field";
import { SbomSourceFields } from "@/cloudsneeker/components/sbom-source-fields";
import { SectionCard } from "@/cloudsneeker/components/section-card";
import { SourcePicker } from "@/cloudsneeker/components/source-picker";
import type { SourceOption } from "@/cloudsneeker/lib/source-options";
import {
  buildTrivyConfig,
  CODE_ARCHIVE_ACCEPT,
  CODE_ARCHIVE_HELP,
  isArchiveMode,
  isSupportedCodeArchive,
  MAX_EXTRA_BRANCHES,
  runsStaticAnalysis,
  SAST_SOURCE,
  toggleSastRuleset,
  trivyTargetFormSchema,
  type TrivyTargetFormInput,
  type TrivyTargetFormValues,
} from "@/cloudsneeker/lib/trivy-form-schema";
import {
  defaultScannersForMode,
  hasFixedScanners,
  labelForProviderType,
  labelForTrivyScanner,
  providerTypesForMode,
  SAST_RULESET_OPTIONS,
  scannersForMode,
  TRIVY_MODE_OPTIONS,
  TRIVY_SCANNER_OPTIONS,
} from "@/cloudsneeker/lib/trivy-modes";
import {
  FORM_CHECK_CLASS,
  FORM_CHOICE_CLASS,
  FORM_CLASS,
  FORM_SELECT_CLASS,
} from "@/cloudsneeker/lib/ui-classes";
import { appSecurityHref } from "@/cloudsneeker/routes";
import {
  SAST_RULESET,
  type SastRuleset,
  TRIVY_MODE,
  type TrivyMode,
  type TrivyScanner,
} from "@/cloudsneeker/types/trivy";
import { Button, Input, Textarea } from "@/components/shadcn";
import {
  MultiSelect,
  MultiSelectContent,
  MultiSelectItem,
  MultiSelectTrigger,
  MultiSelectValue,
} from "@/components/shadcn/select/multiselect";

const SAST_SOURCE_OPTIONS = [
  { value: SAST_SOURCE.REPOSITORY, label: "Git repository" },
  { value: SAST_SOURCE.ARCHIVE, label: "Upload code archive" },
] as const;

const EXCLUDE_PLACEHOLDER = ["tests/**", "**/*.min.js"].join("\n");

type ProviderOption = SourceOption;

interface SelectOption {
  value: string;
  label: string;
}

interface TrivyTargetFormProps {
  providers: ProviderOption[];
  /** Scan profiles to choose from (`value` is the profile reference). */
  profiles?: SelectOption[];
  /** Applications the target can belong to. */
  applications?: SelectOption[];
  /** Saved config keys the form does not edit; kept on save. */
  preservedConfig?: Record<string, unknown>;
  initialValues?: TrivyTargetFormInput;
  targetId?: string;
  defaultMode?: TrivyMode;
  /** Source to preselect on a new target when it fits the default mode. */
  defaultProviderId?: string;
}

/** Providers a mode can attach to; every provider when the mode has no limit. */
const providersForMode = (
  providers: ProviderOption[],
  mode: TrivyMode,
): ProviderOption[] => {
  const requiredTypes = providerTypesForMode(mode);
  return requiredTypes.length === 0
    ? providers
    : providers.filter((provider) =>
        requiredTypes.includes(provider.providerType ?? ""),
      );
};

export const TrivyTargetForm = ({
  providers,
  initialValues,
  targetId,
  defaultMode = TRIVY_MODE.REPO,
  defaultProviderId,
  profiles = [],
  applications = [],
  preservedConfig,
}: TrivyTargetFormProps) => {
  const defaultProviders = providersForMode(providers, defaultMode);
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const form = useForm<TrivyTargetFormInput, unknown, TrivyTargetFormValues>({
    resolver: zodResolver(trivyTargetFormSchema),
    defaultValues: initialValues ?? {
      name: "",
      description: "",
      mode: defaultMode,
      providerId:
        defaultProviders.find((provider) => provider.id === defaultProviderId)
          ?.id ??
        defaultProviders[0]?.id ??
        "",
      scanners: defaultScannersForMode(defaultMode),
      images: "",
      repositoryUrl: "",
      branches: [],
      extraBranches: "",
      staticAnalysis: true,
      archiveB64: "",
      sbom: "",
      namespace: "",
      profile: "",
      applicationId: "",
      sastSource: SAST_SOURCE.REPOSITORY,
      rulesets: [SAST_RULESET.AUTO],
      exclude: "",
      scheduleEnabled: false,
      scheduleCron: "",
      scheduleTimezone: "UTC",
    },
  });

  const mode = useWatch({ control: form.control, name: "mode" }) as TrivyMode;
  const scheduleEnabled = useWatch({
    control: form.control,
    name: "scheduleEnabled",
  });
  const sastSource = useWatch({ control: form.control, name: "sastSource" });
  const staticAnalysis = useWatch({
    control: form.control,
    name: "staticAnalysis",
  });
  const providerId =
    useWatch({ control: form.control, name: "providerId" }) ?? "";
  const branches: string[] =
    useWatch({ control: form.control, name: "branches" }) ?? [];
  const setBranches = (values: string[]) =>
    form.setValue("branches", values, {
      shouldDirty: true,
      shouldValidate: true,
    });
  const branchErrors = form.formState.errors.branches;
  const branchError =
    branchErrors?.message ??
    (Array.isArray(branchErrors)
      ? branchErrors.find((item) => item?.message)?.message
      : undefined);
  const branchField = (
    <RepositoryBranchField
      id="trivy-branches"
      providerId={providerId}
      value={branches}
      onChange={setBranches}
      multiple={false}
      error={branchError}
    />
  );
  const extraBranchesField = (
    <FormField
      id="trivy-extra-branches"
      label="Other branches"
      optional
      help={`Names or patterns such as develop or release/*, one per line (at most ${MAX_EXTRA_BRANCHES}). Every scan also scans these branches when they changed, in this same target.`}
      error={form.formState.errors.extraBranches?.message}
    >
      <Textarea
        id="trivy-extra-branches"
        rows={3}
        className="font-mono text-xs"
        placeholder={["develop", "release/*"].join("\n")}
        {...form.register("extraBranches")}
      />
    </FormField>
  );
  const sbom = useWatch({ control: form.control, name: "sbom" }) ?? "";
  const scanners: TrivyScanner[] =
    useWatch({ control: form.control, name: "scanners" }) ?? [];
  const profile = useWatch({ control: form.control, name: "profile" }) ?? "";
  const availableScanners = scannersForMode(mode);
  const fixedScanners = hasFixedScanners(mode);
  const setScanners = (values: string[]) =>
    form.setValue(
      "scanners",
      availableScanners.filter((name) => values.includes(name)),
      { shouldDirty: true, shouldValidate: true },
    );
  const rulesets: SastRuleset[] =
    useWatch({ control: form.control, name: "rulesets" }) ?? [];
  const toggleRuleset = (value: SastRuleset) =>
    form.setValue("rulesets", toggleSastRuleset(rulesets, value), {
      shouldDirty: true,
      shouldValidate: true,
    });
  const requiredTypes = providerTypesForMode(mode);
  const filteredProviders = providersForMode(providers, mode);

  const onSubmit = form.handleSubmit(async (values) => {
    setSaving(true);
    setError(null);
    const payloadFor = (name: string, branch: string) => ({
      name,
      description: values.description,
      mode: values.mode,
      providerId: values.providerId,
      config: buildTrivyConfig(values, preservedConfig, branch),
      applicationId: values.applicationId || null,
      scheduleEnabled: values.scheduleEnabled,
      scheduleCron: values.scheduleEnabled ? values.scheduleCron : "",
      scheduleTimezone: values.scheduleTimezone || "UTC",
    });
    const errorText = (result: unknown): string | null => {
      if (!result || typeof result !== "object" || !("error" in result)) {
        return null;
      }
      const value = (result as { error?: unknown }).error;
      if (!value) return null;
      return typeof value === "string" ? value : "Failed to save target.";
    };

    if (targetId) {
      const result = await updateTrivyTarget(
        targetId,
        payloadFor(values.name, values.branches[0] ?? ""),
      );
      setSaving(false);
      const message = errorText(result);
      if (message) {
        setError(message);
        return;
      }
      router.push(appSecurityHref(targetId));
      router.refresh();
      return;
    }

    // One target covers every branch: the main one plus "Other branches".
    const result = await createTrivyTarget(
      payloadFor(values.name, values.branches[0] ?? ""),
    );
    setSaving(false);
    const message = errorText(result);
    if (message) {
      setError(message);
      return;
    }
    const createdId = result?.data?.id ? String(result.data.id) : "";
    router.push(createdId ? appSecurityHref(createdId) : appSecurityHref());
    router.refresh();
  });

  const onArchiveSelected = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!isSupportedCodeArchive(file.name)) {
      // 7-Zip, RAR and other formats fail later in the scan worker.
      event.target.value = "";
      form.setValue("archiveB64", "");
      form.setError("archiveB64", {
        type: "manual",
        message: CODE_ARCHIVE_HELP,
      });
      return;
    }
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let index = 0; index < bytes.length; index += 1) {
      binary += String.fromCharCode(bytes[index]);
    }
    form.setValue("archiveB64", btoa(binary), { shouldValidate: true });
  };

  const errors = form.formState.errors;
  const archiveHelp = targetId
    ? `${CODE_ARCHIVE_HELP}. Upload the archive again to replace the stored code.`
    : CODE_ARCHIVE_HELP;
  const modeDescription = TRIVY_MODE_OPTIONS.find(
    (option) => option.value === mode,
  )?.description;

  return (
    <form onSubmit={onSubmit} className={FORM_CLASS}>
      <SectionCard
        title="Target"
        description="How this target appears in lists and reports."
      >
        <FormField id="trivy-name" label="Name" error={errors.name?.message}>
          <Input id="trivy-name" {...form.register("name")} />
        </FormField>
        <FormField
          id="trivy-description"
          label="Description"
          optional
          error={errors.description?.message}
        >
          <Textarea
            id="trivy-description"
            rows={2}
            {...form.register("description")}
          />
        </FormField>
      </SectionCard>

      <SectionCard
        title="What to scan"
        description="Choose the scan type and the connected source it reads."
      >
        <FormField
          id="trivy-mode"
          label="Mode"
          help={modeDescription}
          error={errors.mode?.message}
        >
          <select
            id="trivy-mode"
            className={FORM_SELECT_CLASS}
            {...form.register("mode", {
              // Each mode supports its own scan types; start from its default.
              onChange: (event: ChangeEvent<HTMLSelectElement>) => {
                const nextMode = event.target.value as TrivyMode;
                form.setValue("scanners", defaultScannersForMode(nextMode), {
                  shouldValidate: true,
                });
                // Keep the provider only when the new mode can use it.
                const allowed = providersForMode(providers, nextMode);
                if (
                  !allowed.some(
                    (provider) => provider.id === form.getValues("providerId"),
                  )
                ) {
                  form.setValue("providerId", allowed[0]?.id ?? "");
                }
              },
            })}
          >
            {TRIVY_MODE_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </FormField>

        <FormField
          id="trivy-provider"
          label="Provider"
          help={
            requiredTypes.length > 0
              ? `Requires a ${requiredTypes.map(labelForProviderType).join(" / ")} source. Repositories are listed under the GitHub connection of their owner; add more under Integrations, GitHub.`
              : "Findings attach to the selected provider account."
          }
          error={errors.providerId?.message}
        >
          <SourcePicker
            id="trivy-provider"
            sources={filteredProviders}
            context={providers}
            emptyLabel="No matching providers"
            {...form.register("providerId")}
          />
        </FormField>

        {applications.length > 0 ? (
          <FormField
            id="trivy-application"
            label="Application"
            optional
            help="Groups this target with the other assets of the same product. Its criticality and environment feed finding priority."
          >
            <select
              id="trivy-application"
              className={FORM_SELECT_CLASS}
              {...form.register("applicationId")}
            >
              <option value="">Not assigned</option>
              {applications.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </FormField>
        ) : null}

        {availableScanners.length > 0 && profiles.length > 0 ? (
          <FormField
            id="trivy-profile"
            label="Scan profile"
            optional
            help="A profile sets the scan types and options. Without one, the application's or organization's default applies and the scan types below are used."
          >
            <select
              id="trivy-profile"
              className={FORM_SELECT_CLASS}
              {...form.register("profile")}
            >
              <option value="">Default</option>
              {profiles.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </FormField>
        ) : null}

        {availableScanners.length > 0 && !profile ? (
          <FormField
            id="trivy-scanners"
            label="Scan types"
            help={
              fixedScanners
                ? "This source always runs every scan type listed."
                : `Available for this mode: ${availableScanners.map(labelForTrivyScanner).join(", ")}.`
            }
            error={errors.scanners?.message}
          >
            <MultiSelect
              values={fixedScanners ? [...availableScanners] : scanners}
              onValuesChange={setScanners}
            >
              <MultiSelectTrigger
                id="trivy-scanners"
                aria-label="Scan types"
                aria-invalid={Boolean(errors.scanners)}
                disabled={fixedScanners}
              >
                <MultiSelectValue placeholder="Choose scan types" />
              </MultiSelectTrigger>
              <MultiSelectContent search={false}>
                {TRIVY_SCANNER_OPTIONS.filter((option) =>
                  availableScanners.includes(option.value),
                ).map((option) => (
                  <MultiSelectItem
                    key={option.value}
                    value={option.value}
                    badgeLabel={option.label}
                    keywords={[option.label]}
                  >
                    <span className="flex min-w-0 flex-col">
                      {option.label}
                      <span className="text-text-neutral-tertiary text-xs">
                        {option.description}
                      </span>
                    </span>
                  </MultiSelectItem>
                ))}
              </MultiSelectContent>
            </MultiSelect>
          </FormField>
        ) : null}

        {mode === TRIVY_MODE.IMAGE ? (
          <FormField
            id="trivy-images"
            label="Images"
            help="One image reference per line."
            error={errors.images?.message}
          >
            <Textarea id="trivy-images" rows={3} {...form.register("images")} />
          </FormField>
        ) : null}

        {mode === TRIVY_MODE.REPO ? (
          <FormField
            id="trivy-repo"
            label="Repository URL"
            error={errors.repositoryUrl?.message}
          >
            <Input
              id="trivy-repo"
              placeholder="https://github.com/acme/app"
              {...form.register("repositoryUrl")}
            />
          </FormField>
        ) : null}

        {mode === TRIVY_MODE.REPO ? branchField : null}
        {mode === TRIVY_MODE.REPO ? extraBranchesField : null}

        {mode === TRIVY_MODE.REPO ? (
          <label htmlFor="trivy-static-analysis" className={FORM_CHOICE_CLASS}>
            <input
              id="trivy-static-analysis"
              type="checkbox"
              className={FORM_CHECK_CLASS}
              {...form.register("staticAnalysis")}
            />
            <span className="flex min-w-0 flex-col">
              Static analysis (SAST)
              <span className="text-text-neutral-tertiary text-xs">
                Also analyze the source code for security bugs in the same scan.
                No separate static analysis target is needed.
              </span>
            </span>
          </label>
        ) : null}

        {isArchiveMode(mode) ? (
          <FormField
            id="trivy-archive"
            label="Code archive"
            help={archiveHelp}
            error={errors.archiveB64?.message}
          >
            <Input
              id="trivy-archive"
              type="file"
              accept={CODE_ARCHIVE_ACCEPT}
              onChange={onArchiveSelected}
            />
          </FormField>
        ) : null}

        {mode === TRIVY_MODE.SBOM ? (
          <SbomSourceFields
            value={sbom}
            onChange={(next) =>
              form.setValue("sbom", next, {
                shouldDirty: true,
                shouldValidate: true,
              })
            }
            error={errors.sbom?.message}
          />
        ) : null}

        {mode === TRIVY_MODE.K8S ? (
          <FormField
            id="trivy-namespace"
            label="Namespace"
            optional
            help="Leave blank to scan every namespace."
            error={errors.namespace?.message}
          >
            <Input id="trivy-namespace" {...form.register("namespace")} />
          </FormField>
        ) : null}
      </SectionCard>

      {runsStaticAnalysis(mode, staticAnalysis) ? (
        <SectionCard
          title={mode === TRIVY_MODE.SAST ? "Source code" : "Static analysis"}
          description={
            mode === TRIVY_MODE.SAST
              ? "Where the code comes from and which rule packs run. To scan a repository's dependencies too, use a code repository target with static analysis turned on instead."
              : "Rule packs the static analysis step runs on the same checkout."
          }
        >
          {mode === TRIVY_MODE.SAST ? (
            <>
              <FormChoiceGroup legend="Source">
                <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:gap-4">
                  {SAST_SOURCE_OPTIONS.map((option) => (
                    <label
                      key={option.value}
                      htmlFor={`trivy-sast-source-${option.value}`}
                      className={FORM_CHOICE_CLASS}
                    >
                      <input
                        id={`trivy-sast-source-${option.value}`}
                        type="radio"
                        value={option.value}
                        className={FORM_CHECK_CLASS}
                        {...form.register("sastSource")}
                      />
                      {option.label}
                    </label>
                  ))}
                </div>
              </FormChoiceGroup>

              {sastSource === SAST_SOURCE.ARCHIVE ? (
                <FormField
                  id="trivy-sast-archive"
                  label="Code archive"
                  help={archiveHelp}
                  error={errors.archiveB64?.message}
                >
                  <Input
                    id="trivy-sast-archive"
                    type="file"
                    accept={CODE_ARCHIVE_ACCEPT}
                    onChange={onArchiveSelected}
                  />
                </FormField>
              ) : (
                <FormField
                  id="trivy-sast-repo"
                  label="Repository URL"
                  help="Use the repository saved on the selected source. Access tokens stay on the source, never in the URL."
                  error={errors.repositoryUrl?.message}
                >
                  <Input
                    id="trivy-sast-repo"
                    placeholder="https://github.com/acme/app"
                    {...form.register("repositoryUrl")}
                  />
                </FormField>
              )}

              {sastSource === SAST_SOURCE.ARCHIVE ? null : branchField}
              {sastSource === SAST_SOURCE.ARCHIVE ? null : extraBranchesField}
            </>
          ) : null}

          <FormChoiceGroup legend="Rule packs" error={errors.rulesets?.message}>
            <div className="grid gap-2 sm:grid-cols-2">
              {SAST_RULESET_OPTIONS.map((option) => (
                <label
                  key={option.value}
                  htmlFor={`trivy-sast-ruleset-${option.value}`}
                  className={FORM_CHOICE_CLASS}
                >
                  <input
                    id={`trivy-sast-ruleset-${option.value}`}
                    type="checkbox"
                    className={FORM_CHECK_CLASS}
                    checked={rulesets.includes(option.value)}
                    onChange={() => toggleRuleset(option.value)}
                  />
                  <span className="flex min-w-0 flex-col">
                    {option.label}
                    {option.description ? (
                      <span className="text-text-neutral-tertiary text-xs">
                        {option.description}
                      </span>
                    ) : null}
                  </span>
                </label>
              ))}
            </div>
          </FormChoiceGroup>

          <FormField
            id="trivy-sast-exclude"
            label="Exclude paths"
            optional
            help="One glob per line."
            error={errors.exclude?.message}
          >
            <Textarea
              id="trivy-sast-exclude"
              rows={3}
              className="font-mono text-xs"
              placeholder={EXCLUDE_PLACEHOLDER}
              {...form.register("exclude")}
            />
          </FormField>
        </SectionCard>
      ) : null}

      <SectionCard
        title="Schedule"
        description="Run this target automatically. Leave it off to scan on demand."
      >
        <label htmlFor="trivy-schedule-enabled" className={FORM_CHOICE_CLASS}>
          <input
            id="trivy-schedule-enabled"
            type="checkbox"
            className={FORM_CHECK_CLASS}
            {...form.register("scheduleEnabled")}
          />
          Enable schedule
        </label>

        {scheduleEnabled ? (
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField
              id="trivy-cron"
              label="Cron"
              help="Five fields: minute hour day month weekday."
              error={errors.scheduleCron?.message}
            >
              <Input
                id="trivy-cron"
                className="font-mono"
                placeholder="0 9 * * 1"
                {...form.register("scheduleCron")}
              />
            </FormField>
            <FormField
              id="trivy-tz"
              label="Timezone"
              error={errors.scheduleTimezone?.message}
            >
              <Input
                id="trivy-tz"
                placeholder="UTC"
                {...form.register("scheduleTimezone")}
              />
            </FormField>
          </div>
        ) : null}
      </SectionCard>

      <FormAlert message={error} />

      <FormActions>
        <Button
          type="button"
          variant="ghost"
          onClick={() =>
            router.push(
              targetId ? appSecurityHref(targetId) : appSecurityHref(),
            )
          }
        >
          Cancel
        </Button>
        <Button
          type="submit"
          disabled={saving || filteredProviders.length === 0}
        >
          <BusyLabel busy={saving}>
            {saving ? "Saving…" : targetId ? "Save changes" : "Create target"}
          </BusyLabel>
        </Button>
      </FormActions>
    </form>
  );
};
