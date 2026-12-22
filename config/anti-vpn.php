<?php

return [
    // Emergency switch (.env): ANTI_VPN_DISABLE_BLOCKING=true -> nothing is blocked anymore, detections are still logged.
    'disable_blocking' => (bool) env('ANTI_VPN_DISABLE_BLOCKING', false),
];
