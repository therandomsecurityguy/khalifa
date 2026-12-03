// A secret scheduled for deletion can't be read until it is restored, so it
// is never a rule target, a path hop or a path end. One definition for the
// rules, the compliance controls and the API's attack-path search.
export const PENDING_DELETION_PROPERTY = 'deleted_date';
export const NOT_PENDING_DELETION = `hasNot('${PENDING_DELETION_PROPERTY}')`;
