// Projected classroom receipts. Original SHA-256 values are preserved.
export const consolePair = {
  revision: "fe582854f550b2274dbf8d51b2858ffc354dc79a491434df153f8875a790c705",
  items: [
    {
      tool: "semgrep",
      path: "Example.java",
      line: 1,
      rule: "classroom-console",
      level: "note",
      message: "Direct console output",
      levelSource: "rule_default",
      reportSha256:
        "0da2871e7c407c7a1b5a4abf93dd263debcab9effb52f83ec1709a4788c8b018",
    },
    {
      tool: "codeql",
      path: "Example.java",
      line: 1,
      rule: "java/penguin-classroom-console",
      level: "warning",
      message:
        "Review this use of standard output under the classroom style policy.",
      levelSource: "rule_default",
      reportSha256:
        "eb9ba5a7bd4bdb699c1e8e1c594ca07b0c87e7d71eee1d29eb4c9ae13bc2a5ee",
    },
  ],
  hashes: {
    semgrep: "0da2871e7c407c7a1b5a4abf93dd263debcab9effb52f83ec1709a4788c8b018",
    codeql: "eb9ba5a7bd4bdb699c1e8e1c594ca07b0c87e7d71eee1d29eb4c9ae13bc2a5ee",
  },
};
export const coursePairs = [
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00046.java",
    line: 50,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00046.java",
    line: 50,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00070.java",
    line: 74,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00070.java",
    line: 74,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00071.java",
    line: 74,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00071.java",
    line: 74,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00073.java",
    line: 88,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00073.java",
    line: 88,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00141.java",
    line: 64,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00141.java",
    line: 64,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00141.java",
    line: 66,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00141.java",
    line: 66,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00223.java",
    line: 74,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00223.java",
    line: 74,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
  {
    tool: "Semgrep OSS",
    path: "/src/BenchmarkTest00223.java",
    line: 76,
    level: "error",
    levelSource: "default",
    rule: "weak-java-digest",
    message: "Check the cryptographic purpose of this weak digest.",
    reportSha256:
      "fa81c7c8d6424cfd7b2ec86361cfd516eea6c70a60a2c4306214ab2eeb2c39b4",
  },
  {
    tool: "PMD",
    path: "file:///src/BenchmarkTest00223.java",
    line: 76,
    level: "warning",
    levelSource: "default",
    rule: "WeakDigestLiteral",
    message: "Review weak digest literal and its use.",
    reportSha256:
      "651f13881b4c8bc7e448ef37d000e368ee728fd3b6ca415e36a07a8a859d41de",
  },
];
