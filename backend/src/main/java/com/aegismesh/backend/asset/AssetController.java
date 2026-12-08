package com.aegismesh.backend.asset;

import com.aegismesh.backend.alert.Severity;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Tenant-scoped critical-asset inventory consumed by the Risk Assessment
 * agent and managed by tenant admins. Reads are open to every authenticated
 * role including the AI service token; writes require ADMIN/PLATFORM_ADMIN
 * (enforced in SecurityConfig).
 */
@RestController
@RequestMapping("/api/assets")
public class AssetController {

    private final AssetRepository assets;

    public AssetController(AssetRepository assets) {
        this.assets = assets;
    }

    public record AssetResponse(
            Long id, String name, String network, String criticality,
            Instant createdAt
    ) {
        static AssetResponse from(Asset asset) {
            return new AssetResponse(
                    asset.getId(), asset.getName(), asset.getNetwork(),
                    asset.getCriticality().name(), asset.getCreatedAt());
        }
    }

    public record CreateAssetRequest(
            @NotBlank @Size(max = 128) String name,
            @NotBlank @Size(max = 64) String network,
            @NotNull Severity criticality
    ) {
    }

    @GetMapping
    public List<AssetResponse> list() {
        return assets.findAll().stream()
                .sorted((a, b) -> a.getNetwork().compareTo(b.getNetwork()))
                .map(AssetResponse::from)
                .toList();
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateAssetRequest request) {
        Asset saved = assets.save(new Asset(
                request.name().trim(), request.network().trim(), request.criticality()));
        return ResponseEntity.status(HttpStatus.CREATED).body(AssetResponse.from(saved));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        if (assets.existsById(id)) {
            assets.deleteById(id);
            return ResponseEntity.noContent().build();
        }
        return ResponseEntity.notFound().build();
    }
}
