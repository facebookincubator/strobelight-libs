// Copyright (c) Meta Platforms, Inc. and affiliates.

#pragma once

#include "strobelight/bpf_lib/python/include/OffsetConfig.h"

struct task_struct;

long bpf_probe_read_user_task(
    void* dst,
    unsigned int size,
    const void* unsafe_ptr,
    struct task_struct* task);

static inline __attribute__((always_inline)) void* pystacks_get_frame_code(
    void* frame,
    const OffsetConfig* offsets,
    uintptr_t jit_executable_dealloc,
    struct task_struct* task) {
  if (!frame) {
    return NULL;
  }

  const bool interpreter_frame =
      offsets->PyVersion_major >= 3 && offsets->PyVersion_minor >= 11;
  const uintptr_t code_offset = interpreter_frame
      ? offsets->PyInterpreterFrame_code
      : offsets->PyFrameObject_code;
  if (code_offset == BPF_LIB_DEFAULT_FIELD_OFFSET) {
    return NULL;
  }

  void* code = NULL;
  if (bpf_probe_read_user_task(
          &code, sizeof(code), (char*)frame + code_offset, task)) {
    return NULL;
  }
  if (interpreter_frame) {
    code = (void*)((uintptr_t)code & ~(uintptr_t)1);
  }
  if (!code || !jit_executable_dealloc || offsets->PyVersion_major != 3 ||
      offsets->PyVersion_minor < 14) {
    return code;
  }
  if (offsets->PyObject_type == BPF_LIB_DEFAULT_FIELD_OFFSET ||
      offsets->PyTypeObject_dealloc == BPF_LIB_DEFAULT_FIELD_OFFSET) {
    return NULL;
  }

  void* type = NULL;
  uintptr_t dealloc = 0;
  if (bpf_probe_read_user_task(
          &type, sizeof(type), (char*)code + offsets->PyObject_type, task) ||
      !type ||
      bpf_probe_read_user_task(
          &dealloc,
          sizeof(dealloc),
          (char*)type + offsets->PyTypeObject_dealloc,
          task)) {
    return NULL;
  }
  if (dealloc != jit_executable_dealloc) {
    return code;
  }
  if (offsets->PyJitExecutable_code == BPF_LIB_DEFAULT_FIELD_OFFSET) {
    return NULL;
  }

  // Meta Python's JIT executable type is per-interpreter. Its deallocator
  // identifies wrappers without invoking the frame reifier in the tracee.
  void* jit_code = NULL;
  if (bpf_probe_read_user_task(
          &jit_code,
          sizeof(jit_code),
          (char*)code + offsets->PyJitExecutable_code,
          task)) {
    return NULL;
  }
  return jit_code;
}
