#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include "afl-fuzz.h"

#ifndef FLIP_BIT
#define FLIP_BIT(_ar, _b) do { \
    u8* _arf = (u8*)(_ar); \
    u32 _bf = (_b); \
    _arf[(_bf) >> 3] ^= (128 >> ((_bf) & 7)); \
  } while (0)
#endif

#define Tabu_Length 4

// 全局状态结构体
typedef struct my_mutator {
    afl_state_t *afl;
    u32 *position_map;
    int *Tabu_Table;
    double *byte_score;
    int *New_Case_Tabu_Bytes;
    size_t allocated_size; // 记录当前分配的最大内存
} my_mutator_t;

// ==========================================
// 1. 轮盘赌位置选择（融合了禁忌表和适应度）
// ==========================================
static s32 Get_Byte_Mutate_Pos(int mutate_bits_len, u32 map_len, u32 *position_map, int *Tabu_Table, double *byte_score) {
  if (!position_map || !Tabu_Table || !byte_score || map_len == 0) return -1;
  
  s32 ret = -1;
  u32 position_map_len = 0;
  double *cumulative_probabilities = calloc(map_len, sizeof(double));
  if (!cumulative_probabilities) return -1;

  int prev_start_of_1_block = -1;
  int in_0_block = 1;
  int num_bytes = (mutate_bits_len / 8) > 0 ? (mutate_bits_len / 8) : 1;

  for (u32 i = 0; i < map_len; i++) {
    if (Tabu_Table[i] == 0) {
      if (in_0_block) {
        prev_start_of_1_block = i;
        in_0_block = 0;
      }
    } else {
      if ((!in_0_block) && (prev_start_of_1_block != -1)) {
        for (int j = prev_start_of_1_block; j < (int)i - num_bytes + 1; j++) {
            position_map[position_map_len] = j;
            if(position_map_len == 0) cumulative_probabilities[position_map_len] = byte_score[j];
            else cumulative_probabilities[position_map_len] = cumulative_probabilities[position_map_len - 1] + byte_score[j];
            position_map_len++;
        }
      }
      in_0_block = 1;
    }
  }

  if (!in_0_block && prev_start_of_1_block != -1) {
    for (int j = prev_start_of_1_block; j < (int)map_len - num_bytes + 1; j++) {
        position_map[position_map_len] = j;
        if(position_map_len == 0) cumulative_probabilities[position_map_len] = byte_score[j];
        else cumulative_probabilities[position_map_len] = cumulative_probabilities[position_map_len - 1] + byte_score[j];
        position_map_len++;
    }
  }

  if (position_map_len > 0) {
    double random_prob = ((double) rand() / RAND_MAX) * cumulative_probabilities[position_map_len - 1];
    s32 random_pos = -1;
    for (u32 i = 0; i < position_map_len; i++) {
      if(random_prob <= cumulative_probabilities[i]) {
        random_pos = i;
        break;
      }
    }
    if (random_pos >= 0) {
      if (mutate_bits_len >= 8) ret = position_map[random_pos];
      else {
        if (mutate_bits_len == 1) ret = (position_map[random_pos] << 3) + (rand() % 8);
        else if (mutate_bits_len == 2) ret = (position_map[random_pos] << 3) + (rand() % 7);
        else if (mutate_bits_len == 4) ret = (position_map[random_pos] << 3) + (rand() % 5);
      }
    }
  } 
  free(cumulative_probabilities);
  return ret;
}

static s32 Get_Byte_Insert_Pos(u32 map_len, u32 *position_map, int *Tabu_Table) {
  s32 ret = -1; u32 position_map_len = 0;
  for (u32 i = 0; i < map_len; i++) {
    if (Tabu_Table[i] == 0) position_map[position_map_len++] = i;
  }
  if (position_map_len > 0) ret = position_map[rand() % position_map_len];
  return ret;
}

static s32 Get_Byte_Delete_Pos(int mutate_bits_len, u32 map_len, u32 * position_map, int * Tabu_Table) {
  s32 ret = -1; u32 position_map_len = 0; int prev_start_of_1_block = -1; int in_0_block = 1; int num_bytes = (mutate_bits_len / 8) > 0 ? (mutate_bits_len / 8) : 1;
  for (u32 i = 0; i < map_len; i++) {
    if (Tabu_Table[i] == 0) {
      if (in_0_block) { prev_start_of_1_block = i; in_0_block = 0; }
    } else {
      if (!in_0_block && prev_start_of_1_block != -1) {
        for (int j = prev_start_of_1_block; j < (int)i - num_bytes + 1; j++) position_map[position_map_len++] = j;
      }
      in_0_block = 1;
    }
  }
  if (!in_0_block && prev_start_of_1_block != -1) {
    for (int j = prev_start_of_1_block; j < (int)map_len - num_bytes + 1; j++) position_map[position_map_len++] = j;
  }
  if (position_map_len > 0) {
    u32 random_pos = rand() % position_map_len;
    if (mutate_bits_len >= 8) ret = position_map[random_pos];
    else {
      if (mutate_bits_len == 1) ret = (position_map[random_pos] << 3) + (rand() % 8);
      else if (mutate_bits_len == 2) ret = (position_map[random_pos] << 3) + (rand() % 7);
      else if (mutate_bits_len == 4) ret = (position_map[random_pos] << 3) + (rand() % 5);
    }
  }
  return ret;
}

// ==========================================
// 2. AFL++ 接口实现
// ==========================================
void *afl_custom_init(afl_state_t *afl, unsigned int seed) {
    srand(seed);
    my_mutator_t *data = calloc(1, sizeof(my_mutator_t));
    data->afl = afl;
    data->allocated_size = 0;
    return data;
}

size_t afl_custom_fuzz(my_mutator_t *data, uint8_t *buf, size_t buf_size, u8 **out_buf, 
                       uint8_t *add_buf, size_t add_buf_size, size_t max_size) {
    *out_buf = malloc(max_size);
    if (!*out_buf) return 0;
    memcpy(*out_buf, buf, buf_size);
    u32 temp_len = buf_size;

    // 【核心修复】根据 max_size 一次性分配充足的内存，防止多次插入导致越界
    size_t required_size = max_size > temp_len ? max_size : temp_len;
    if (data->allocated_size < required_size) {
        size_t old_size = data->allocated_size;
        data->position_map = realloc(data->position_map, required_size * sizeof(u32));
        data->Tabu_Table = realloc(data->Tabu_Table, required_size * sizeof(int));
        data->New_Case_Tabu_Bytes = realloc(data->New_Case_Tabu_Bytes, required_size * sizeof(int));
        data->byte_score = realloc(data->byte_score, required_size * sizeof(double));
        for (size_t i = old_size; i < required_size; i++) {
            data->Tabu_Table[i] = 0;
            data->New_Case_Tabu_Bytes[i] = 0;
            data->byte_score[i] = 1.0;
        }
        data->allocated_size = required_size;
    }

    // 每次调用前重置状态（只重置当前输入长度，避免对 max_size 做全量清零）
    memset(data->Tabu_Table, 0, buf_size * sizeof(int));
    memset(data->New_Case_Tabu_Bytes, 0, buf_size * sizeof(int));
    for (size_t i = 0; i < buf_size; i++) data->byte_score[i] = 1.0;

    // 随机选择变异堆叠次数
    u32 use_stacking = 1 << (1 + (rand() % 4)); 

    // === 开始变异 ===
    for (u32 i = 0; i < use_stacking; i++) {
        switch (rand() % 19) { 
            case 0: { // Flip 1 bit
                s32 bit_loc = Get_Byte_Mutate_Pos(1, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (bit_loc == -1) break;
                data->New_Case_Tabu_Bytes[bit_loc >> 3] = Tabu_Length; 
                FLIP_BIT(*out_buf, bit_loc);
                break;
            }
            case 1: { // Flip 2 bits
                s32 now_loc = Get_Byte_Mutate_Pos(2, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break;
                data->New_Case_Tabu_Bytes[now_loc >> 3] = Tabu_Length; 
                FLIP_BIT(*out_buf, now_loc); FLIP_BIT(*out_buf, now_loc + 1);
                break;
            }
            case 2: { // Flip 4 bits
                s32 now_loc = Get_Byte_Mutate_Pos(4, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break;
                data->New_Case_Tabu_Bytes[now_loc >> 3] = Tabu_Length; 
                FLIP_BIT(*out_buf, now_loc); FLIP_BIT(*out_buf, now_loc + 1);
                FLIP_BIT(*out_buf, now_loc + 2); FLIP_BIT(*out_buf, now_loc + 3);
                break;
            }
            case 3: { // Flip 8 bits (1 byte)
                s32 now_loc = Get_Byte_Mutate_Pos(8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break;
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                (*out_buf)[now_loc] ^= 0xFF;
                break;
            }
            case 4: { // Flip 16 bits
                if (temp_len < 2) break;
                s32 now_loc = Get_Byte_Mutate_Pos(16, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 1 >= (s32)temp_len) break;
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u16*)(*out_buf + now_loc) ^= 0xFFFF;
                break;
            }
            case 5: { // Flip 32 bits
                if (temp_len < 4) break;
                s32 now_loc = Get_Byte_Mutate_Pos(32, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 3 >= (s32)temp_len) break;
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u32*)(*out_buf + now_loc) ^= 0xFFFFFFFF;
                break;
            }
            case 6: { // Sub byte
                s32 now_loc = Get_Byte_Mutate_Pos(8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                (*out_buf)[now_loc] -= 1 + (rand() % 35);
                break;
            }
            case 7: { // Add byte
                s32 now_loc = Get_Byte_Mutate_Pos(8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                (*out_buf)[now_loc] += 1 + (rand() % 35);
                break;
            }
            case 8: { // Sub word
                if (temp_len < 2) break;
                s32 now_loc = Get_Byte_Mutate_Pos(16, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 1 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u16*)(*out_buf + now_loc) -= 1 + (rand() % 35);
                break;
            }
            case 9: { // Add word
                if (temp_len < 2) break;
                s32 now_loc = Get_Byte_Mutate_Pos(16, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 1 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u16*)(*out_buf + now_loc) += 1 + (rand() % 35);
                break;
            }
            case 10: { // Sub dword
                if (temp_len < 4) break;
                s32 now_loc = Get_Byte_Mutate_Pos(32, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 3 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u32*)(*out_buf + now_loc) -= 1 + (rand() % 35);
                break;
            }
            case 11: { // Add dword
                if (temp_len < 4) break;
                s32 now_loc = Get_Byte_Mutate_Pos(32, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 3 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                *(u32*)(*out_buf + now_loc) += 1 + (rand() % 35);
                break;
            }
            case 12: { // Set interesting 8
                s32 now_loc = Get_Byte_Mutate_Pos(8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                s8 interesting_8[] = { -128, -1, 0, 1, 16, 32, 64, 100, 127 };
                (*out_buf)[now_loc] = interesting_8[rand() % 9];
                break;
            }
            case 13: { // Set interesting 16
                if (temp_len < 2) break;
                s32 now_loc = Get_Byte_Mutate_Pos(16, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 1 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                s16 interesting_16[] = { -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767 };
                *(u16*)(*out_buf + now_loc) = interesting_16[rand() % 10];
                break;
            }
            case 14: { // Set interesting 32
                if (temp_len < 4) break;
                s32 now_loc = Get_Byte_Mutate_Pos(32, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1 || now_loc + 3 >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                s32 interesting_32[] = { -2147483648, -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647 };
                *(u32*)(*out_buf + now_loc) = interesting_32[rand() % 8];
                break;
            }
            case 15: { // XOR random byte
                s32 now_loc = Get_Byte_Mutate_Pos(8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (now_loc == -1) break; 
                data->New_Case_Tabu_Bytes[now_loc] = Tabu_Length; 
                (*out_buf)[now_loc] ^= 1 + (rand() % 255);
                break;
            }
            case 16: { // Delete bytes
                s32 del_len = 1 + (rand() % 128);
                if (temp_len < 16 || (s32)temp_len - del_len <= 16) break;
                s32 del_from = Get_Byte_Delete_Pos(del_len * 8, temp_len, data->position_map, data->Tabu_Table);
                if (del_from == -1) break;
                memmove(*out_buf + del_from, *out_buf + del_from + del_len, temp_len - del_from - del_len);
                temp_len -= del_len;
                break;
            }
                        case 17: { // Clone/Insert bytes
                s32 clone_len = 1 + (rand() % 128);
                // 【核心修复】如果克隆长度大于当前数据长度，强制把克隆长度砍到数据长度
                if (clone_len > (s32)temp_len) {
                    clone_len = temp_len; 
                }
                if (clone_len <= 0) break; // 如果数据是空的，直接跳过

                if (temp_len + clone_len >= max_size) break;
                u8 actually_clone = rand() % 4;
                
                // 现在的 temp_len - clone_len + 1 绝对 >= 1，不会报错
                s32 clone_from = rand() % (temp_len - clone_len + 1);
                s32 clone_to = Get_Byte_Insert_Pos(temp_len, data->position_map, data->Tabu_Table);
                if (clone_to == -1) break;

                u8* new_buf = malloc(temp_len + clone_len);
                memcpy(new_buf, *out_buf, clone_to);
                if (actually_clone) memcpy(new_buf + clone_to, *out_buf + clone_from, clone_len);
                else memset(new_buf + clone_to, rand() % 256, clone_len);
                memcpy(new_buf + clone_to + clone_len, *out_buf + clone_to, temp_len - clone_to);

                free(*out_buf);
                *out_buf = new_buf;
                temp_len += clone_len;
                break;
            }
            case 18: { // Overwrite chunk
                if (temp_len < 2) break;
                s32 copy_len = 1 + (rand() % 128);
                if (copy_len >= (s32)temp_len) copy_len = temp_len - 1;
                s32 copy_from = rand() % (temp_len - copy_len + 1);
                s32 copy_to = Get_Byte_Mutate_Pos(copy_len * 8, temp_len, data->position_map, data->Tabu_Table, data->byte_score);
                if (copy_to == -1 || copy_to + copy_len >= (s32)temp_len) break; 
                data->New_Case_Tabu_Bytes[copy_to] = Tabu_Length;
                if (copy_from != copy_to) memmove(*out_buf + copy_to, *out_buf + copy_from, copy_len);
                break;
            }
        }
    }

    return temp_len;
}

void afl_custom_deinit(my_mutator_t *data) {
    if (data->position_map) free(data->position_map);
    if (data->Tabu_Table) free(data->Tabu_Table);
    if (data->New_Case_Tabu_Bytes) free(data->New_Case_Tabu_Bytes);
    if (data->byte_score) free(data->byte_score);
    free(data);
}