/* Host stand-in for main.h as kconfirm.c uses it: GPIO registers, the HAL tick, PRIMASK. */
#ifndef MAIN_H
#define MAIN_H
#include <stdbool.h>
#include <stdint.h>
typedef struct {
  volatile uint32_t MODER, OTYPER, OSPEEDR, PUPDR, IDR, ODR, BSRR, LCKR;
} GPIO_TypeDef;
extern GPIO_TypeDef fake_gpioa, fake_gpiob, fake_gpioh;
#define GPIOA (&fake_gpioa)
#define GPIOB (&fake_gpiob)
#define GPIOH (&fake_gpioh)
#define GPIO_LCKR_LCKK (1u << 16)
extern volatile uint32_t uwTick;
extern uint32_t uwTickFreq;
extern uint32_t fake_primask;
static inline uint32_t __get_PRIMASK(void) { return fake_primask; }
static inline void __disable_irq(void) { fake_primask = 1u; }
static inline void __set_PRIMASK(uint32_t m) { fake_primask = m; }
#endif
