import React from 'react';

interface SafeTextProps {
  content: string | null | undefined;
  maxLength?: number;
  className?: string;
  isSecretOrEvidence?: boolean;
}

// Client-side defense-in-depth secret masker (complements backend redaction)
const SENSITIVE_PATTERNS = [
  /AKIA[0-9A-Z]{16}/g,
  /AKIA_ARGUS_TEST_[A-Z0-9]{16}/g,
  /Bearer\s+[A-Za-z0-9_\-\.]+/gi,
  /(token|secret|password|apikey)=['"]?[A-Za-z0-9_\-\.]+['"]?/gi,
];

export const SafeText: React.FC<SafeTextProps> = ({
  content,
  maxLength,
  className = '',
  isSecretOrEvidence = false,
}) => {
  if (content === null || content === undefined || content === '') {
    return <span className="text-gray-500 italic">—</span>;
  }

  // Apply secret masking
  let sanitized = String(content);
  for (const pattern of SENSITIVE_PATTERNS) {
    sanitized = sanitized.replace(pattern, '[REDACTED_SECRET]');
  }

  // Length bounding
  const isTruncated = maxLength && sanitized.length > maxLength;
  const displayText = isTruncated ? sanitized.slice(0, maxLength) + '…' : sanitized;

  return (
    <span
      className={`font-mono text-xs break-all ${isSecretOrEvidence ? 'text-amber-300/90' : 'text-gray-300'} ${className}`}
      title={isTruncated ? sanitized : undefined}
    >
      {displayText}
    </span>
  );
};
