import {
  cloudFormationNeedsUpload,
  stackParameters,
  templateFileName,
} from "@/cloudsneeker/lib/aws-role-template";

interface RoleTemplateUploadStepsProps {
  quickCreateUrl: string;
}

/** What to do on the CloudFormation page when quick-create is unavailable. */
export const RoleTemplateUploadSteps = ({
  quickCreateUrl,
}: RoleTemplateUploadStepsProps) => {
  if (!cloudFormationNeedsUpload()) return null;
  const parameters = stackParameters(quickCreateUrl);

  return (
    <ol
      aria-label="CloudFormation steps"
      className="text-text-neutral-secondary flex list-decimal flex-col gap-1 pl-5 text-sm"
    >
      <li>
        The button downloads <code>{templateFileName()}</code> and opens
        CloudFormation.
      </li>
      <li>
        Choose <strong>Upload a template file</strong>, pick the downloaded
        file, and select <strong>Next</strong>.
      </li>
      {parameters.length > 0 && (
        <li>
          Enter these values, then create the stack:
          <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
            {parameters.map(({ name, value }) => (
              <div key={name} className="contents">
                <dt className="font-medium">{name}</dt>
                <dd className="font-mono break-all">{value}</dd>
              </div>
            ))}
          </dl>
        </li>
      )}
    </ol>
  );
};
