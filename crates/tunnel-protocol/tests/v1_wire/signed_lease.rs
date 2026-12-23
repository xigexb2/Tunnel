use super::*;
use tunnel_protocol::p2p::lease;

#[test]
fn preserves_signed_xtcp_lease_frame_with_pqc_signing_domain() -> Result<()> {
    let offer = lease::Offer {
        scope: lease::Scope {
            issuer: "issuer".into(),
            access_id: TICKET,
            owner: "owner".into(),
            path: "fixture".into(),
            revision: 257,
            peers: [
                lease::Endpoint {
                    device: "visitor".into(),
                    control_certificate: "visitor-control".into(),
                    control_epoch: EPOCH,
                    direct_certificate: "visitor-direct".into(),
                },
                lease::Endpoint {
                    device: "provider".into(),
                    control_certificate: "provider-control".into(),
                    control_epoch: TICKET,
                    direct_certificate: "provider-direct".into(),
                },
            ],
        },
        audience: lease::Audience::Provider,
        key: vec![],
    };
    let lease = lease::Lease {
        sequence: 5,
        issued_at: 1_800_000_000,
        expires_at: 1_800_000_030,
        signature: vec![0, 255],
    };
    assert_eq!(
        offer.scope.signing_bytes(offer.audience, &lease),
        fixture("xtcp_signing_bytes")?
    );
    check_message(
        "p2p_signed_lease",
        Protocol::Visitor,
        3,
        Response::P2pSignedLease { lease },
    )
}
