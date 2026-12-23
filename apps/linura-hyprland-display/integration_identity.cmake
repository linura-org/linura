function(linura_display_integration_identity source_dir output_dir)
    # Shared by compositor and protected owner builds. No build path, clock,
    # environment variable or compiler-generated file enters this source ID.
    set(inputs
        CMakeLists.txt
        compositor_display_service.cpp compositor_display_service.h
        display_transaction.cpp display_transaction.h
        protected_interaction.cpp protected_interaction.h
        protected_input_retirement.cpp protected_input_retirement.h
        protected_key_delivery.h
        protected_frame.h native_first_frame_gate.h native_frame_sources.h
        native_current_frame_gate.h
        protected_scope_history.h
        protected_opaque_buffer.h
        protected_wire.cpp protected_wire.h
        protocols/linura-protected-display-v1.xml
        integration_identity.cmake source_integration.py
        pinned_backend.cpp pinned_integration.h pinned_protected.cpp pinned_protected.h
        tests/native_write_fault.h
        rule_overlay.h native_scale.h
        native_bus_deadline.h native_power_inhibitor.cpp native_power_inhibitor.h
        native_inhibitor_fd.h
        native_owner_admission.cpp native_owner_admission.h owner_identity.cpp
        native_output_identity.h recovery_witness.h recovery_rule.h recovery_lineage.h startup_fence.h
        current_lifetime_chain.h replacement_protection_fences.h
        native_kernel_scanout.h
        native_output_commit_history.h
        ordinary_release_intent.h ordinary_release_grant.h
        native_process_privilege.h native_environment.h original_restoration_grant.h owned_native_fd.h native_digest.h native_baseline_guard.h original_finalization_intent.h original_finalization_grant.h original_native_release_grant.h original_completion_grant.h original_power_retirement.h original_current_commit.h original_final_retirement.h original_successor_preparation.h sealed_native_material.h
        wire_endpoint.cpp wire_endpoint.h
        protocols/linura-display-management-v1.xml
    )
    set(material "linura.hyprland-display.source.v1\n")
    foreach(input IN LISTS inputs)
        if(NOT EXISTS "${source_dir}/${input}" OR IS_SYMLINK "${source_dir}/${input}")
            message(FATAL_ERROR "Missing or substituted pinned native integration source: ${input}")
        endif()
        file(SHA256 "${source_dir}/${input}" input_digest)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source_dir}/${input}")
        string(APPEND material "${input}\n${input_digest}\n")
    endforeach()
    string(SHA256 LINURA_DISPLAY_INTEGRATION_DIGEST "${material}")
    file(MAKE_DIRECTORY "${output_dir}")
    file(WRITE "${output_dir}/linura-display-integration-build.h"
        "#pragma once\n\nnamespace Linura::HyprlandDisplay {\n"
        "inline constexpr char IntegrationSourceDigest[] = \"${LINURA_DISPLAY_INTEGRATION_DIGEST}\";\n}\n")
endfunction()
