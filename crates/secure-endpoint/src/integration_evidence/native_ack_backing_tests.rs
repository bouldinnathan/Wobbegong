use super::*;

#[test]
fn fixed_ack_phases_cover_clone_decoder_and_ciphertext_restore_overlap() {
    restored_roles::check_ack().unwrap();
    let processing = restored_roles::ack_processing_bound().unwrap();
    let output = restored_roles::ack_output_limit().unwrap();
    assert!(processing > 128 * 48 * 1024);
    assert!(processing < restored_roles::WORKING_BYTES);
    assert!(output > crate::integration_evidence::MAX_SEALED_DELIVERY_BYTES * 3);
    assert_eq!(output, restored_roles::incoming_output_limit().unwrap());
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!("ACK processing bound {processing}; output allowance {output}");
}
