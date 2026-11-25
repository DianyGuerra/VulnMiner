import { Controller, Get, Patch, Param, Body, Query, UseGuards, Req } from "@nestjs/common";
import * as crypto from "crypto";

@Controller("api/v1/users")
export class UsersController {
  constructor(private readonly userService: any, private readonly userRepo: any) {}

  @Get(":id")
  async findOne(@Param("id") id: string) {
    return this.userService.findById(id);
  }

  @Patch(":id")
  async update(@Param("id") id: string, @Body() body: any) {
    return this.userRepo.save({ id, ...body });
  }

  @UseGuards(JwtAuthGuard)
  @Get("me/:id")
  async findOwnProfile(@Param("id") id: string, @Req() req: AuthRequest) {
    return this.userService.findOneForOwner(id, req.user.id);
  }

  export function hashUserPassword(pwd: string): string {
    return crypto.createHash("md5").update(pwd).digest("hex");
  }
}
