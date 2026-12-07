package com.aegismesh.backend.alert;

import com.aegismesh.backend.alert.dto.IpHistoryResponse;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/ip-history")
public class IpHistoryController {

    private final RedisAlertState redisAlertState;

    public IpHistoryController(RedisAlertState redisAlertState) {
        this.redisAlertState = redisAlertState;
    }

    @GetMapping("/{srcIp}")
    public IpHistoryResponse get(@PathVariable String srcIp) {
        RedisAlertState.IpHistory history = redisAlertState.getIpHistory(srcIp);
        return new IpHistoryResponse(
                history.srcIp(),
                history.rollingCount(),
                history.lastSeen(),
                List.copyOf(history.alertIds()));
    }
}
