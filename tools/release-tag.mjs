import semver from "semver";

export const scopedTagPrefix = "baselabs_bounded_authority_protocol_signer-v";

/** Both names are reserved for publication, regardless of which name is canonical. */
export function releaseTagCandidates(version) {
  return [`v${version}`, `${scopedTagPrefix}${version}`];
}

export function releaseTag(version) {
  const [bare, scoped] = releaseTagCandidates(version);
  return semver.lte(version, "2.0.1") ? bare : scoped;
}
