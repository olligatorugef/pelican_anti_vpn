<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('anti_vpn_settings', function (Blueprint $table) {
            $table->string('key')->primary();
            $table->longText('value')->nullable();
            $table->timestamps();
        });

        Schema::create('anti_vpn_detections', function (Blueprint $table) {
            $table->bigIncrements('id');
            $table->string('ip', 45)->index();
            $table->unsignedInteger('user_id')->nullable()->index();
            $table->string('username')->nullable();
            $table->json('categories');
            $table->json('sources')->nullable();
            $table->string('action', 16)->index();   // logged | blocked
            $table->string('context', 16);            // login | panel | api | sftp
            $table->string('path')->nullable();
            $table->timestamp('created_at')->nullable()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('anti_vpn_detections');
        Schema::dropIfExists('anti_vpn_settings');
    }
};
