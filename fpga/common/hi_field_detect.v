//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
//
// Passive dual-band field detector (PM5 HF major mode 6).
// Drives no carrier; reports whether an external HF and/or LF reader field is
// present. HF presence = ADC envelope peak-to-peak over a window; LF presence =
// cross_lo edge activity. A status byte is streamed over SSP exactly like the
// HF sniffer, so the ARM reads it through the same path. bit0 = LF, bit1 = HF.
//-----------------------------------------------------------------------------

module hi_field_detect(
    input ck_1356meg,
    input [7:0] adc_d,
    input cross_lo,
    input [7:0] threshold,
    input sleep,

    output ssp_din,
    output reg ssp_frame,
    output ssp_clk,
    output adc_clk,
    output pwr_lo,
    output pwr_hi,
    output pwr_oe1,
    output pwr_oe2,
    output pwr_oe3,
    output pwr_oe4
);

// Listen only, never drive a field.
assign pwr_hi  = 1'b0;
assign pwr_lo  = 1'b0;
assign pwr_oe1 = 1'b0;
assign pwr_oe2 = 1'b0;
assign pwr_oe3 = 1'b0;
assign pwr_oe4 = 1'b0;

assign adc_clk = sleep ? 1'b0 : ck_1356meg;  // gate the ADC clock while asleep

// ~8192 carrier cycles per measurement window (~600 us).
reg [12:0] win = 13'd0;
wire win_done = (win == 13'h1fff);

// HF presence: peak-to-peak of the rectified envelope vs a tunable threshold.
reg [7:0] hf_min = 8'hff;
reg [7:0] hf_max = 8'h00;
reg       hf_present = 1'b0;

// LF presence: count cross_lo edges in the window (cross_lo toggles at the LF
// carrier when a reader field is present). Synchronise it into this domain.
reg        cross_lo_1 = 1'b0;
reg        cross_lo_2 = 1'b0;
reg [9:0]  lf_edges = 10'd0;
reg        lf_present = 1'b0;

always @(posedge ck_1356meg) begin
    if (sleep) begin
        // Analog unit powered down (PAN_EN low); hold the detector in reset so it
        // wakes on a clean window and never latches a power-up envelope transient.
        win <= 13'd0;
        hf_min <= 8'hff;
        hf_max <= 8'h00;
        lf_edges <= 10'd0;
        hf_present <= 1'b0;
        lf_present <= 1'b0;
        cross_lo_1 <= cross_lo;
        cross_lo_2 <= cross_lo_1;
    end else begin
        win <= win + 1'b1;

        if (adc_d < hf_min) hf_min <= adc_d;
        if (adc_d > hf_max) hf_max <= adc_d;

        cross_lo_1 <= cross_lo;
        cross_lo_2 <= cross_lo_1;
        if (cross_lo_1 ^ cross_lo_2) lf_edges <= lf_edges + 1'b1;

        if (win_done) begin
            hf_present <= ((hf_max - hf_min) > threshold);
            lf_present <= (lf_edges > 10'd8);
            hf_min <= 8'hff;
            hf_max <= 8'h00;
            lf_edges <= 10'd0;
        end
    end
end

// Stream {6'b0, hf_present, lf_present} as an 8-bit SSP frame, same timing as
// hi_sniffer so the ARM-side read is unchanged.
wire [7:0] status = {6'b000000, hf_present, lf_present};
reg  [7:0] ssp_out = 8'd0;
reg  [2:0] ssp_cnt = 3'd0;

assign ssp_clk = ~ck_1356meg;
assign ssp_din = ssp_out[0];

always @(posedge ssp_clk) begin
    ssp_cnt <= ssp_cnt + 1'b1;

`ifdef WITH_TIMODE
    if (ssp_cnt[2:0] == 3'b111)
        ssp_frame <= 1'b1;
`endif

    if (ssp_cnt[2:0] == 3'b000) begin
        ssp_out[7:0] <= status;
`ifdef WITH_TIMODE
        ssp_frame <= 1'b0;
`else
        ssp_frame <= 1'b1;
`endif
    end else begin
        ssp_out[7:0] <= {1'b0, ssp_out[7:1]};
`ifndef WITH_TIMODE
        ssp_frame <= 1'b0;
`endif
    end
end
endmodule
