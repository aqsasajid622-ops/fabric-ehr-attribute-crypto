/*
 * The attribute universe.
 *
 * Attributes are written `name@AUTHORITY`. The suffix is not decoration: it decides which
 * attribute authority issues the key, and MA-ABE is multi-authority precisely so that a
 * hospital, a laboratory, a regulator and an insurer can each certify their own staff
 * without a central party able to impersonate all of them.
 *
 * The catalogue below is what the registration form offers. It is not a closed set --
 * `owner:<patientId>@PAT` is minted per patient at registration, which is what lets a
 * patient always decrypt their own record no matter what clinical policy also applies.
 */

export const AUTHORITIES = {
    HOSP: {
        name: 'HOSP',
        label: 'City Hospital',
        description: 'Employs clinicians and certifies their role and department',
        attributes: [
            'role:doctor@HOSP',
            'role:cardiologist@HOSP',
            'role:radiologist@HOSP',
            'role:nurse@HOSP',
            'dept:cardiology@HOSP',
            'dept:radiology@HOSP',
            'dept:emergency@HOSP',
            'staff:senior@HOSP',
        ],
    },
    LAB: {
        name: 'LAB',
        label: 'Reference Laboratory',
        description: 'Certifies laboratory technicians and their specialisms',
        attributes: ['role:technician@LAB', 'lab:pathology@LAB', 'lab:radiology@LAB'],
    },
    GOV: {
        name: 'GOV',
        label: 'Health Regulator',
        description: 'Certifies emergency responders and regulatory auditors',
        attributes: ['role:emergency@GOV', 'role:regulator@GOV'],
    },
    INS: {
        name: 'INS',
        label: 'Insurance Provider',
        description: 'Certifies insurers entitled to run computations over encrypted claims',
        attributes: ['role:insurer@INS', 'plan:premium@INS'],
    },
    PAT: {
        name: 'PAT',
        label: 'Patient Registry',
        description: 'Certifies patients and mints the ownership attribute for their own records',
        attributes: ['role:patient@PAT'],
    },
};

export const ROLES = {
    patient: { defaultAuthority: 'PAT', defaultAttributes: ['role:patient@PAT'] },
    doctor: { defaultAuthority: 'HOSP', defaultAttributes: ['role:doctor@HOSP'] },
    nurse: { defaultAuthority: 'HOSP', defaultAttributes: ['role:nurse@HOSP'] },
    technician: { defaultAuthority: 'LAB', defaultAttributes: ['role:technician@LAB'] },
    emergency: { defaultAuthority: 'GOV', defaultAttributes: ['role:emergency@GOV'] },
    regulator: { defaultAuthority: 'GOV', defaultAttributes: ['role:regulator@GOV'] },
    insurer: { defaultAuthority: 'INS', defaultAttributes: ['role:insurer@INS'] },
};

/** The attribute that makes a patient the owner of their own records. */
export function ownerAttribute(patientId) {
    return `owner:${patientId}@PAT`;
}

/** Every attribute the registration UI offers, flattened. */
export function catalogue() {
    return Object.values(AUTHORITIES).flatMap((authority) =>
        authority.attributes.map((attribute) => ({
            attribute,
            authority: authority.name,
            label: authority.label,
        }))
    );
}

/**
 * A sensible default policy for a new record: the patient always retains access, and one
 * clinical clause is added on top.
 */
export function defaultPolicy(patientId, clinicalClause) {
    const owner = ownerAttribute(patientId);
    return clinicalClause ? `${owner} OR (${clinicalClause})` : owner;
}
